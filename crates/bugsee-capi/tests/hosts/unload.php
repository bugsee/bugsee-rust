<?php
/*
 * PHP's FFI closes a library when the object that loaded it goes. After a call
 * that returns a status the library must stay all the same, with what it keeps.
 * Linux only (it reads /proc/self/maps).
 *
 * Usage: php unload.php LIBRARY CDEF_FILE quiet|status
 *   quiet   only calls that return no status: PHP really unloads the library,
 *           which shows that the other mode can fail.
 *   status  options are made and set: the library must stay mapped.
 */
declare(strict_types=1);

[, $library, $cdef, $mode] = $argv;
$library = realpath($library);

function mapped(string $library): bool
{
    return strpos(file_get_contents('/proc/self/maps'), $library) !== false;
}

function use_it(string $library, string $cdef, bool $status): void
{
    $ffi = FFI::cdef(file_get_contents($cdef), $library);
    $ffi->bugsee_abi_version();
    if (!$status) {
        return;
    }
    $options = $ffi->new('BugseeOptions *');
    if ($ffi->bugsee_options_new(0x00010000, FFI::addr($options)) !== 0) {
        exit("FAIL options_new\n");
    }
    $key = 'com.bugsee.option.config.app-token';
    if ($ffi->bugsee_options_set_string($options, $key, strlen($key), 'token', 5) !== 0) {
        exit("FAIL set_string\n");
    }
    $ffi->bugsee_options_free($options);
}

if (mapped($library)) {
    exit("FAIL the library is mapped before it is loaded\n");
}
for ($i = 0; $i < 3; $i++) {
    use_it($library, $cdef, $mode === 'status');
    gc_collect_cycles();
    $stays = mapped($library);
    if ($stays !== ($mode === 'status')) {
        exit('FAIL after the last FFI object went the library is ' . ($stays ? 'still' : 'not') . " mapped\n");
    }
}
echo "php unload ($mode): ok\n";
