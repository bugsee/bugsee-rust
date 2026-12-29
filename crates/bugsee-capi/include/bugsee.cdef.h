/* Generated from bugsee.h (cc -E -P -DBUGSEE_CDEF bugsee.h). Do not edit by hand. */
enum {
BUGSEE_ABI_MAJOR = 1,
BUGSEE_ABI_MINOR = 0,
BUGSEE_ABI_VERSION = 0x00010000
};
typedef int32_t BugseeStatus;
enum {
BUGSEE_STATUS_OK = 0,
BUGSEE_STATUS_NOT_LAUNCHED = 1,
BUGSEE_STATUS_NOOP = 2,
BUGSEE_STATUS_ALREADY_LAUNCHED = 3,
BUGSEE_STATUS_DROPPED = 4,
BUGSEE_STATUS_DEGRADED = 5,
BUGSEE_STATUS_FALLBACK = 6,
BUGSEE_STATUS_TRUNCATED = 7,
BUGSEE_STATUS_INVALID_ARGUMENT = -1,
BUGSEE_STATUS_INVALID_HANDLE = -2,
BUGSEE_STATUS_INVALID_STATE = -3,
BUGSEE_STATUS_ABI_MISMATCH = -4,
BUGSEE_STATUS_UNSUPPORTED = -5,
BUGSEE_STATUS_UNKNOWN_KEY = -6,
BUGSEE_STATUS_TYPE_MISMATCH = -7,
BUGSEE_STATUS_LIMIT_EXCEEDED = -8,
BUGSEE_STATUS_TIMEOUT = -9,
BUGSEE_STATUS_IO = -10,
BUGSEE_STATUS_REENTRANT = -11,
BUGSEE_STATUS_PANIC = -12,
BUGSEE_STATUS_INTERNAL = -13
};
typedef struct BugseeOptions BugseeOptions;
typedef struct BugseeReport BugseeReport;
typedef struct BugseeSpan BugseeSpan;
typedef struct BugseeEntry BugseeEntry;
typedef struct BugseeRequest BugseeRequest;
enum {
BUGSEE_STATE_STOPPED = 0,
BUGSEE_STATE_LAUNCHING = 1,
BUGSEE_STATE_LAUNCHED = 2,
BUGSEE_STATE_STOPPING = 3,
BUGSEE_STATE_EARLY = 4,
BUGSEE_STATE_ENDED = 5
};
enum {
BUGSEE_LEVEL_ERROR = 1,
BUGSEE_LEVEL_WARNING = 2,
BUGSEE_LEVEL_INFO = 3,
BUGSEE_LEVEL_DEBUG = 4,
BUGSEE_LEVEL_VERBOSE = 5
};
enum {
BUGSEE_LOG_SOURCE_UNKNOWN = 0,
BUGSEE_LOG_SOURCE_STDOUT = 1,
BUGSEE_LOG_SOURCE_STDERR = 2,
BUGSEE_LOG_SOURCE_PLATFORM = 3,
BUGSEE_LOG_SOURCE_SDK_API = 4,
BUGSEE_LOG_SOURCE_WEBVIEW = 5,
BUGSEE_LOG_SOURCE_CUSTOM = 98
};
enum {
BUGSEE_BREADCRUMB_DEBUG = 1,
BUGSEE_BREADCRUMB_INFO = 2,
BUGSEE_BREADCRUMB_WARNING = 3,
BUGSEE_BREADCRUMB_ERROR = 4,
BUGSEE_BREADCRUMB_FATAL = 5
};
enum {
BUGSEE_SEVERITY_LOW = 1,
BUGSEE_SEVERITY_MEDIUM = 2,
BUGSEE_SEVERITY_HIGH = 3,
BUGSEE_SEVERITY_CRITICAL = 4,
BUGSEE_SEVERITY_BLOCKER = 5
};
enum {
BUGSEE_VALUE_TEXT = 1,
BUGSEE_VALUE_JSON = 2
};
enum {
BUGSEE_ENTRY_LOG = 1,
BUGSEE_ENTRY_EVENT = 2,
BUGSEE_ENTRY_TRACE = 3,
BUGSEE_ENTRY_BREADCRUMB = 4,
BUGSEE_ENTRY_NETWORK = 5
};
enum {
BUGSEE_ENTRY_FLAG_FILTER = 1
};
enum {
BUGSEE_CRASH_SIGNAL_NONE = 0,
BUGSEE_CRASH_SIGNAL_ABRT = 1,
BUGSEE_CRASH_SIGNAL_SEGV = 2,
BUGSEE_CRASH_SIGNAL_BUS = 4,
BUGSEE_CRASH_SIGNAL_ILL = 8,
BUGSEE_CRASH_SIGNAL_FPE = 16,
BUGSEE_CRASH_SIGNAL_TRAP = 32,
BUGSEE_CRASH_SIGNAL_SYS = 64,
BUGSEE_CRASH_SIGNAL_DEFAULT = 128,
BUGSEE_CRASH_SIGNAL_QUIT = 256,
BUGSEE_CRASH_SIGNAL_PIPE = 512,
BUGSEE_CRASH_SIGNAL_ALL = 0x7F
};
enum {
BUGSEE_STORAGE_DISK = 1,
BUGSEE_STORAGE_DEGRADED = 2,
BUGSEE_STORAGE_CRASH_RECOVERY = 4,
BUGSEE_STORAGE_MAY_BE_EPHEMERAL = 8
};
enum {
BUGSEE_CAP_NATIVE_CRASH = 1,
BUGSEE_CAP_REPORT_FATAL = 2,
BUGSEE_CAP_EARLY_START = 3,
BUGSEE_CAP_THREAD_PREPARE = 4,
BUGSEE_CAP_REPORT_HANDLER = 5,
BUGSEE_CAP_REPORT_HANDLER_ASYNC = 6,
BUGSEE_CAP_ENTRY_FILTER = 7,
BUGSEE_CAP_POLLED_CALLBACKS = 8,
BUGSEE_CAP_DISPATCH_HANDLE = 9,
BUGSEE_CAP_ATTACHMENTS = 10,
BUGSEE_CAP_CRASH_ATTACHMENTS = 11,
BUGSEE_CAP_CRASH_DOCUMENT_EDIT = 12,
BUGSEE_CAP_SPANS = 13,
BUGSEE_CAP_NETWORK_EVENTS = 14,
BUGSEE_CAP_BREADCRUMBS = 15,
BUGSEE_CAP_CAPTURE_BATCH = 16,
BUGSEE_CAP_DATA_DELETION = 18,
BUGSEE_CAP_NOTIFY = 19,
BUGSEE_CAP_EXIT_FLUSH = 20,
BUGSEE_CAP_EARLY_EXIT_HOOK = 21,
BUGSEE_CAP_TERMINATION_FLUSH = 22,
BUGSEE_CAP_RELAUNCH = 23,
BUGSEE_CAP_OUT_OF_PROCESS = 24,
BUGSEE_CAP_NATIVE_ERROR = 25,
BUGSEE_CAP_OPTIONS_READBACK = 26,
BUGSEE_CAP_EVENT_LISTENER = 27,
BUGSEE_CAP_DIAGNOSTIC_SINK = 28,
BUGSEE_CAP_ATTACHMENT_FILE = 29,
BUGSEE_CAP_TRANSPORT = 30,
BUGSEE_CAP_BUILTIN_TRANSPORT = 31
};
enum {
BUGSEE_INFO_VERSION = 1,
BUGSEE_INFO_BUILD = 2,
BUGSEE_INFO_DATA_DIR = 3,
BUGSEE_INFO_DEVICE_ID = 4,
BUGSEE_INFO_SESSION_ID = 5,
BUGSEE_INFO_USER_IDENTIFIER = 6,
BUGSEE_INFO_ATTRIBUTES = 7,
BUGSEE_INFO_OPTIONS_EFFECTIVE = 8,
BUGSEE_INFO_OPTIONS_HOST = 9,
BUGSEE_INFO_STATS = 10,
BUGSEE_INFO_HOST = 11
};
enum {
BUGSEE_REPORT_ID = 1,
BUGSEE_REPORT_TYPE = 2,
BUGSEE_REPORT_SUMMARY = 3,
BUGSEE_REPORT_DESCRIPTION = 4,
BUGSEE_REPORT_USER_IDENTIFIER = 5,
BUGSEE_REPORT_SEVERITY = 6,
BUGSEE_REPORT_LABELS = 7,
BUGSEE_REPORT_ATTRIBUTES = 8,
BUGSEE_REPORT_ATTACHMENTS = 9,
BUGSEE_REPORT_CRASH_DOCUMENT = 10,
BUGSEE_REPORT_TIMESTAMP = 11
};
enum {
BUGSEE_ATTACHMENT_MOVE = 1
};
enum {
BUGSEE_SPAN_NAME = 1,
BUGSEE_SPAN_DESCRIPTION = 2
};
enum {
BUGSEE_SPAN_STATUS_OK = 0,
BUGSEE_SPAN_STATUS_ERROR = 1,
BUGSEE_SPAN_STATUS_TIMEOUT = 2,
BUGSEE_SPAN_STATUS_CANCELLED = 3,
BUGSEE_SPAN_STATUS_DEADLINE_EXCEEDED = 4,
BUGSEE_SPAN_STATUS_UNKNOWN = 5
};
enum {
BUGSEE_CALLBACK_POLLED = 1,
BUGSEE_CALLBACK_DIRECT = 2,
BUGSEE_CALLBACK_POLLED_ANY = 3
};
enum {
BUGSEE_SLOT_APP = 0,
BUGSEE_SLOT_BINDING = 1
};
enum {
BUGSEE_REPORT_PHASE_BEFORE = 1,
BUGSEE_REPORT_PHASE_AFTER = 2
};
enum {
BUGSEE_REPORT_FLAG_TERMINATING = 1,
BUGSEE_REPORT_FLAG_RECOVERED = 2,
BUGSEE_REPORT_FLAG_REPEATED = 4
};
enum {
BUGSEE_HANDLER_DONE = 0,
BUGSEE_HANDLER_PENDING = 1
};
enum {
BUGSEE_FILTER_DROP = 0,
BUGSEE_FILTER_KEEP = 1
};
enum {
BUGSEE_EVENT_LAUNCHED = 0,
BUGSEE_EVENT_STOPPED = 1,
BUGSEE_EVENT_RELAUNCHED_AFTER_CRASH = 2,
BUGSEE_EVENT_BEFORE_REPORT_SHOWN = 3,
BUGSEE_EVENT_AFTER_REPORT_SHOWN = 4,
BUGSEE_EVENT_BEFORE_REPORT_UPLOADED = 5,
BUGSEE_EVENT_AFTER_REPORT_UPLOADED = 6,
BUGSEE_EVENT_BEFORE_FEEDBACK_SHOWN = 7,
BUGSEE_EVENT_AFTER_FEEDBACK_SHOWN = 8,
BUGSEE_EVENT_BEFORE_REPORT_ASSEMBLED = 9,
BUGSEE_EVENT_AFTER_REPORT_ASSEMBLED = 10,
BUGSEE_EVENT_REPORT_UPLOAD_RETRY = 11,
BUGSEE_EVENT_REPORT_UPLOAD_FAILED = 12,
BUGSEE_EVENT_BLACKOUT_STARTED = 13,
BUGSEE_EVENT_BLACKOUT_ENDED = 14,
BUGSEE_EVENT_REPORT_ASSEMBLY_FAILED = 15,
BUGSEE_EVENT_LAUNCHING = 100,
BUGSEE_EVENT_STOPPING = 101,
BUGSEE_EVENT_PAUSED = 102,
BUGSEE_EVENT_RESUMED = 103,
BUGSEE_EVENT_REPORT_DROPPED = 104,
BUGSEE_EVENT_STORAGE_DEGRADED = 105
};
enum {
BUGSEE_REQUEST_KIND_SEND = 1,
BUGSEE_REQUEST_KIND_UPLOAD = 2,
BUGSEE_REQUEST_KIND_LIST = 3,
BUGSEE_REQUEST_KIND_ABANDONED = 4
};
enum {
BUGSEE_REQUEST_KIND = 1,
BUGSEE_REQUEST_METHOD = 2,
BUGSEE_REQUEST_URL = 3,
BUGSEE_REQUEST_NAME = 4,
BUGSEE_REQUEST_PATH = 5,
BUGSEE_REQUEST_HEADER_COUNT = 6,
BUGSEE_REQUEST_HEADER_NAME = 7,
BUGSEE_REQUEST_HEADER_VALUE = 8,
BUGSEE_REQUEST_BODY_SIZE = 9,
BUGSEE_REQUEST_TIMEOUT = 10,
BUGSEE_REQUEST_ABANDONED_REQUEST = 11,
BUGSEE_REQUEST_START_ID = 12
};
enum {
BUGSEE_TRANSPORT_DECLINED = 0,
BUGSEE_TRANSPORT_DONE = 1,
BUGSEE_TRANSPORT_PENDING = 2,
BUGSEE_TRANSPORT_UNSUPPORTED = 3
};
enum {
BUGSEE_DELETE_INTERMEDIATE = 1,
BUGSEE_DELETE_REPORTS = 2
};
enum {
BUGSEE_LIMIT_ERROR_DOCUMENT = 1048576,
BUGSEE_LIMIT_FATAL_DOCUMENT = 8388608,
BUGSEE_LIMIT_FALLBACK_TEXT = 65536,
BUGSEE_LIMIT_FATAL_PENDING = 4,
BUGSEE_LIMIT_ATTACHMENTS = 5,
BUGSEE_LIMIT_ATTACHMENT_BYTES = 3145728,
BUGSEE_LIMIT_ATTRIBUTE_VALUE = 1024,
BUGSEE_LIMIT_ATTRIBUTES_TOTAL = 25600,
BUGSEE_LIMIT_BATCH = 4194304,
BUGSEE_LIMIT_RESPONSE_BODY = 1048576,
BUGSEE_LIMIT_UPLOAD_LIST = 1024,
BUGSEE_LIMIT_UPLOAD_NAME = 255,
BUGSEE_LIMIT_RETRY_AFTER = 3600
};
typedef int32_t ( *BugseeReportHandlerFn)(BugseeReport *report, int32_t phase,
uint32_t flags, void *user_data);
typedef int32_t ( *BugseeEntryFilterFn)(BugseeEntry *entry, int32_t kind,
void *user_data);
typedef void ( *BugseeEventFn)(int32_t event, const char *detail,
size_t detail_len, void *user_data);
typedef void ( *BugseeDiagnosticFn)(int32_t level, const char *message,
size_t message_len, void *user_data);
typedef int32_t ( *BugseeTransportFn)(BugseeRequest *request, void *user_data);
uint32_t bugsee_abi_version(void);
const char * bugsee_version(void);
int32_t bugsee_has_capability(int32_t capability);
const char * bugsee_status_name(int32_t status);
size_t bugsee_last_error(char *buf, size_t cap);
BugseeStatus bugsee_get_info(int32_t what, char *buf, size_t cap,
size_t *out_len);
int64_t bugsee_now_ms(void);
BugseeStatus bugsee_options_new(uint32_t abi_version, BugseeOptions **out);
void bugsee_options_free(BugseeOptions *options);
BugseeStatus bugsee_options_set_string(BugseeOptions *options,
const char *key, size_t key_len,
const char *value, size_t value_len);
BugseeStatus bugsee_options_set_bool(BugseeOptions *options,
const char *key, size_t key_len,
int32_t value);
BugseeStatus bugsee_options_set_int(BugseeOptions *options,
const char *key, size_t key_len,
int64_t value);
BugseeStatus bugsee_options_set_double(BugseeOptions *options,
const char *key, size_t key_len,
double value);
BugseeStatus bugsee_options_set_json(BugseeOptions *options,
const char *json, size_t json_len,
uint32_t *out_skipped);
BugseeStatus bugsee_options_get(const BugseeOptions *options,
const char *key, size_t key_len,
char *buf, size_t cap, size_t *out_len);
BugseeStatus bugsee_start_early(const BugseeOptions *options);
BugseeStatus bugsee_launch(const BugseeOptions *options);
BugseeStatus bugsee_relaunch(const BugseeOptions *options);
BugseeStatus bugsee_stop(void);
BugseeStatus bugsee_flush(uint32_t timeout_ms);
BugseeStatus bugsee_shutdown(uint32_t timeout_ms);
int32_t bugsee_state(void);
BugseeStatus bugsee_pause(void);
BugseeStatus bugsee_resume(void);
BugseeStatus bugsee_set_termination_flush(uint32_t timeout_ms);
BugseeStatus bugsee_storage_status(uint32_t *out_flags);
BugseeStatus bugsee_delete_data(uint32_t flags);
BugseeStatus bugsee_register_runtime(const char *name, size_t name_len,
const char *version,
size_t version_len);
BugseeStatus bugsee_prepare_current_thread(void);
BugseeStatus bugsee_set_crash_attachment(const char *name, size_t name_len,
const char *path, size_t path_len,
const char *mime, size_t mime_len);
BugseeStatus bugsee_report_error(const void *document,
size_t document_len);
BugseeStatus bugsee_report_fatal(const void *document,
size_t document_len);
BugseeStatus bugsee_report_native_error(const char *name, size_t name_len,
const char *reason,
size_t reason_len,
const char *domain,
size_t domain_len,
uint32_t skip_frames);
BugseeStatus bugsee_set_user_identifier(const char *identifier,
size_t identifier_len);
BugseeStatus bugsee_set_attribute(const char *key, size_t key_len,
const char *value, size_t value_len,
int32_t value_type);
BugseeStatus bugsee_clear_attribute(const char *key, size_t key_len);
BugseeStatus bugsee_clear_attributes(void);
int32_t bugsee_log_enabled(int32_t level);
BugseeStatus bugsee_log(int32_t level, const char *message,
size_t message_len);
BugseeStatus bugsee_log_from(int32_t level, int32_t source,
const char *tag, size_t tag_len,
const char *message, size_t message_len,
int64_t timestamp_ms);
BugseeStatus bugsee_event(const char *name, size_t name_len,
const char *params, size_t params_len);
BugseeStatus bugsee_trace(const char *name, size_t name_len,
const char *value, size_t value_len,
int32_t value_type);
BugseeStatus bugsee_breadcrumb(int32_t level,
const char *category, size_t category_len,
const char *type, size_t type_len,
const char *message, size_t message_len,
const char *data, size_t data_len);
BugseeStatus bugsee_network_event(const char *event, size_t event_len,
const void *body, size_t body_len);
BugseeStatus bugsee_capture_batch(const void *batch, size_t batch_len,
uint32_t *out_accepted);
BugseeStatus bugsee_upload(const char *summary, size_t summary_len,
const char *description,
size_t description_len, int32_t severity);
BugseeStatus bugsee_report_create(BugseeReport **out);
BugseeStatus bugsee_report_submit(BugseeReport *report);
BugseeStatus bugsee_report_discard(BugseeReport *report);
BugseeStatus bugsee_report_get(BugseeReport *report, int32_t field,
char *buf, size_t cap, size_t *out_len);
BugseeStatus bugsee_report_set(BugseeReport *report, int32_t field,
const char *value, size_t value_len);
BugseeStatus bugsee_report_get_int(BugseeReport *report, int32_t field,
int64_t *out);
BugseeStatus bugsee_report_set_int(BugseeReport *report, int32_t field,
int64_t value);
BugseeStatus bugsee_report_add_label(BugseeReport *report,
const char *label, size_t label_len);
BugseeStatus bugsee_report_set_attribute(BugseeReport *report,
const char *key, size_t key_len,
const char *value,
size_t value_len,
int32_t value_type);
BugseeStatus bugsee_report_add_attachment(BugseeReport *report,
const char *name,
size_t name_len,
const char *mime,
size_t mime_len,
const void *data,
size_t data_len);
BugseeStatus bugsee_report_add_attachment_file(BugseeReport *report,
const char *name,
size_t name_len,
const char *mime,
size_t mime_len,
const char *path,
size_t path_len,
uint32_t flags);
BugseeStatus bugsee_report_clear_attachments(BugseeReport *report);
BugseeStatus bugsee_notify(const char *notice, size_t notice_len);
BugseeStatus bugsee_span_start(const char *name, size_t name_len,
const char *operation,
size_t operation_len, BugseeSpan **out);
BugseeStatus bugsee_span_start_child(BugseeSpan *parent,
const char *name, size_t name_len,
const char *operation,
size_t operation_len,
BugseeSpan **out);
BugseeStatus bugsee_span_set(BugseeSpan *span, int32_t field,
const char *value, size_t value_len);
BugseeStatus bugsee_span_set_attribute(BugseeSpan *span,
const char *key, size_t key_len,
const char *value,
size_t value_len,
int32_t value_type);
BugseeStatus bugsee_span_finish(BugseeSpan *span, int32_t status);
BugseeStatus bugsee_set_report_handler(int32_t slot,
BugseeReportHandlerFn fn,
void *user_data, int32_t mode);
BugseeStatus bugsee_report_handler_complete(BugseeReport *report);
BugseeStatus bugsee_set_entry_filter(int32_t slot, uint32_t kinds,
BugseeEntryFilterFn fn,
void *user_data, int32_t mode);
BugseeStatus bugsee_entry_get(BugseeEntry *entry, char *buf, size_t cap,
size_t *out_len);
BugseeStatus bugsee_entry_set(BugseeEntry *entry, const char *json,
size_t json_len);
BugseeStatus bugsee_set_event_listener(int32_t slot, BugseeEventFn fn,
void *user_data, int32_t mode);
BugseeStatus bugsee_set_diagnostic_sink(BugseeDiagnosticFn fn,
void *user_data, int32_t mode,
int32_t max_level);
BugseeStatus bugsee_set_transport(BugseeTransportFn fn, void *user_data,
int32_t mode);
BugseeStatus bugsee_transport_upload_finished(const char *name,
size_t name_len,
int64_t start_id,
int32_t http_status,
const char *error,
size_t error_len,
uint32_t retry_after_s);
BugseeStatus bugsee_request_get(BugseeRequest *request, int32_t field,
uint32_t index, char *buf, size_t cap,
size_t *out_len);
BugseeStatus bugsee_request_get_int(BugseeRequest *request, int32_t field,
int64_t *out);
BugseeStatus bugsee_request_read(BugseeRequest *request, uint64_t offset,
void *buf, size_t cap, size_t *out_n);
BugseeStatus bugsee_request_respond(BugseeRequest *request,
int32_t http_status,
const void *body, size_t len,
uint32_t retry_after_s);
BugseeStatus bugsee_request_list_add(BugseeRequest *request,
const char *name, size_t name_len);
BugseeStatus bugsee_dispatch(uint32_t timeout_ms,
uint32_t *out_dispatched);
BugseeStatus bugsee_dispatch_wake(void);
BugseeStatus bugsee_dispatch_handle(intptr_t *out);
