//
//  network.rs
//  bugsee-ffi
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The network of the host, through the C ABI. The host here answers by itself, with
//! no server behind it. The SDK is a process-global singleton: one test.

use std::ffi::{c_char, c_void, CStr, CString};
use std::path::Path;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Mutex;
use std::time::Duration;

use bugsee_ffi::*;
use serde_json::Value;

#[derive(Debug)]
enum Call {
    Send {
        head: String,
        body: Value,
    },
    Upload {
        name: String,
        path: String,
        url: String,
    },
    Ask,
}

struct Host {
    calls: Sender<Call>,
    /// What to do about an upload: 0 = refuse, 1 = take, 2 = take and finish at once.
    upload: Mutex<i32>,
    in_progress: Mutex<Vec<String>>,
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

unsafe fn text(p: *const c_char) -> String {
    unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_string()
}

unsafe fn host<'a>(user_data: *mut c_void) -> &'a Host {
    unsafe { &*user_data.cast::<Host>() }
}

unsafe extern "C" fn send(
    request: *const BugseeHttpRequest,
    response: *mut BugseeHttpResponse,
    user_data: *mut c_void,
) {
    unsafe {
        let r = &*request;
        let mut head = format!("{} {}", text(r.method), text(r.url));
        for h in std::slice::from_raw_parts(r.headers, r.header_count) {
            head += &format!("\n{}: {}", text(h.name), text(h.value));
        }
        let body = serde_json::from_slice(std::slice::from_raw_parts(r.body, r.body_len)).unwrap();
        let answer = if head.contains("/sessions") {
            r#"{"ok":true,"result":{"access_token":"access"}}"#
        } else {
            r#"{"ok":true,"result":{"endpoint":"https://storage/1","issue_id":"i","recording_id":"r"}}"#
        };
        // A wrong answer changes nothing.
        let ok = BugseeStatus::Ok;
        assert_eq!(
            bugsee_http_response_set(response, 200, answer.as_ptr(), answer.len()),
            ok
        );
        let invalid = BugseeStatus::InvalidArgument;
        let null = std::ptr::null();
        assert_eq!(bugsee_http_response_set(response, 0, null, 0), invalid);
        assert_eq!(bugsee_http_response_set(response, 200, null, 1), invalid);
        host(user_data)
            .calls
            .send(Call::Send { head, body })
            .unwrap();
    }
}

unsafe extern "C" fn upload_file(
    name: *const c_char,
    path: *const c_char,
    url: *const c_char,
    user_data: *mut c_void,
) -> i32 {
    unsafe {
        let what = *host(user_data).upload.lock().unwrap();
        if what == 2 {
            let status = bugsee_upload_finished(name, 200, std::ptr::null());
            assert_eq!(status, BugseeStatus::Ok);
        }
        let (name, path, url) = (text(name), text(path), text(url));
        assert!(Path::new(&path).exists());
        let call = Call::Upload { name, path, url };
        host(user_data).calls.send(call).unwrap();
        (what != 0).into()
    }
}

unsafe extern "C" fn uploads_in_progress(
    list: *mut BugseeUploadList,
    user_data: *mut c_void,
) -> i32 {
    unsafe {
        host(user_data).calls.send(Call::Ask).unwrap();
        for name in host(user_data).in_progress.lock().unwrap().iter() {
            let status = bugsee_upload_list_add(list, c(name).as_ptr());
            assert_eq!(status, BugseeStatus::Ok);
        }
        1
    }
}

fn launch(host: &'static Host, data: &Path) {
    let user_data = std::ptr::from_ref(host).cast_mut().cast::<c_void>();
    let mut options = std::ptr::null_mut();
    unsafe {
        bugsee_options_new(BUGSEE_ABI_VERSION, c("token").as_ptr(), &mut options);
        bugsee_options_set_endpoint(options, c("https://api/v2").as_ptr());
        bugsee_options_set_data_dir(options, c(data.to_str().unwrap()).as_ptr());
        bugsee_options_set_native_crash_capture(options, 0);
        assert_eq!(
            bugsee_options_set_network(options, Some(send), None, None, user_data),
            BugseeStatus::InvalidArgument,
            "all or nothing"
        );
        assert_eq!(
            bugsee_options_set_network(
                options,
                Some(send),
                Some(upload_file),
                Some(uploads_in_progress),
                user_data
            ),
            BugseeStatus::Ok
        );
        assert_eq!(bugsee_launch_with_options(options), BugseeStatus::Ok);
        bugsee_options_free(options);
    }
}

fn next(calls: &Receiver<Call>) -> Call {
    let call = calls.recv_timeout(Duration::from_secs(10));
    call.expect("the host is asked for something")
}

fn next_upload(calls: &Receiver<Call>) -> (String, String, String) {
    match next(calls) {
        Call::Upload { name, path, url } => (name, path, url),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_host_does_the_network() {
    let data = std::env::temp_dir().join(format!("bugsee-ffi-network-{}", std::process::id()));
    let (tx, calls) = channel();
    let host: &'static Host = Box::leak(Box::new(Host {
        calls: tx,
        upload: Mutex::new(1),
        in_progress: Mutex::default(),
    }));
    launch(host, &data);

    // The requests of the API, and the bundle by its path.
    assert_eq!(bugsee_upload(), BugseeStatus::Ok);
    let Call::Send { head, body } = next(&calls) else {
        panic!("a session first");
    };
    assert_eq!(
        head,
        "POST https://api/v2/sessions\nContent-Type: application/json\nX-Client-Type: rust"
    );
    assert_eq!(body["app_token"], "token");
    let Call::Send { head, body } = next(&calls) else {
        panic!("then the issue");
    };
    assert!(head.starts_with("POST https://api/v2/issues?app_token=token\n"));
    assert_eq!(body["access_token"], "access");
    let (name, path, url) = next_upload(&calls);
    assert_eq!(url, "https://storage/1");
    assert_eq!(Path::new(&path).file_name().unwrap().to_str(), Some(&*name));

    // It goes on after a relaunch, and the file waits for it.
    assert_eq!(bugsee_stop(), BugseeStatus::Ok);
    host.in_progress.lock().unwrap().push(name.clone());
    launch(host, &data);
    assert!(matches!(next(&calls), Call::Ask));
    assert!(Path::new(&path).exists());

    // Expired: a new link for the same issue. The outcome can come from any thread.
    let finished = c(&name);
    std::thread::spawn(move || unsafe {
        bugsee_upload_finished(finished.as_ptr(), 403, std::ptr::null())
    })
    .join()
    .unwrap();
    // Nothing is left to do for this process once the host has the file again.
    assert_eq!(bugsee_flush(10_000), BugseeStatus::Ok);
    assert!(matches!(next(&calls), Call::Send { .. }), "a new session");
    let Call::Send { body, .. } = next(&calls) else {
        panic!("a renewal");
    };
    assert_eq!(body["uploadDataRenew"]["issueId"], "i");
    assert_eq!(body["uploadDataRenew"]["recordingId"], "r");
    next_upload(&calls);

    // No answer, and an upload that cannot be started: both are tried again.
    *host.upload.lock().unwrap() = 0;
    unsafe { bugsee_upload_finished(c(&name).as_ptr(), 0, c("offline").as_ptr()) };
    assert_eq!(bugsee_flush(300), BugseeStatus::Timeout);
    next_upload(&calls);

    // The outcome may come before the start is acknowledged.
    *host.upload.lock().unwrap() = 2;
    assert_eq!(bugsee_flush(10_000), BugseeStatus::Ok);
    assert!(!Path::new(&path).exists());
    assert_eq!(bugsee_stop(), BugseeStatus::Ok);

    unsafe {
        assert_eq!(
            bugsee_upload_finished(std::ptr::null(), 200, std::ptr::null()),
            BugseeStatus::InvalidArgument
        );
        assert_eq!(
            bugsee_upload_finished(c("x").as_ptr(), 7, std::ptr::null()),
            BugseeStatus::InvalidArgument
        );
    }
    let _ = std::fs::remove_dir_all(&data);
}
