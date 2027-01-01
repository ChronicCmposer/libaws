#![allow(non_camel_case_types)]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_long, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

pub const LIBAWS_MAX_ATTEMPTS: u32 = 6;
pub const LIBAWS_ERROR_CODE_LEN: usize = 128;
pub const LIBAWS_ERROR_MESSAGE_MAX: usize = 512;
pub const LIBAWS_REQUEST_ID_MAX: usize = 128;
pub const LIBAWS_EC2_ERR_AWS_API: i32 = 121;
pub const LIBAWS_SSM_ERR_AWS_API: i32 = 121;
pub const LIBAWS_SSM_PARAM_TIER_MAX: usize = 32;
pub const LIBAWS_CLOUDFRONT_ERR_AWS_API: i32 = 121;
pub const LIBAWS_CLOUDFRONT_INVALIDATION_ID_MAX: usize = 129;
pub const LIBAWS_CLOUDFRONT_STATUS_MAX: usize = 32;
pub const LIBAWS_CLOUDFRONT_CREATE_TIME_MAX: usize = 64;
pub const LIBAWS_CLOUDFRONT_CALLER_REFERENCE_MAX: usize = 129;

#[repr(C)]
struct LibawsCtx {
    _private: [u8; 0],
}

#[repr(C)]
struct LibawsEc2Client {
    _private: [u8; 0],
}

#[repr(C)]
struct LibawsSsmClient {
    _private: [u8; 0],
}

#[repr(C)]
struct LibawsCloudfrontClient {
    _private: [u8; 0],
}

#[repr(C)]
struct LibawsCloudfrontInvalidation {
    id: [c_char; LIBAWS_CLOUDFRONT_INVALIDATION_ID_MAX],
    status: [c_char; LIBAWS_CLOUDFRONT_STATUS_MAX],
    create_time: [c_char; LIBAWS_CLOUDFRONT_CREATE_TIME_MAX],
    caller_reference: [c_char; LIBAWS_CLOUDFRONT_CALLER_REFERENCE_MAX],
    completed: c_int,
}

#[repr(C)]
struct LibawsCredential {
    access_key: *mut c_char,
    secret_key: *mut c_char,
    session_token: *mut c_char,
    expiration_epoch: i64,
}

#[repr(C)]
struct LibawsCredentialProvider {
    state: *mut c_void,
    get_credentials: Option<
        extern "C" fn(
            *mut LibawsCtx,
            *mut c_void,
            *mut LibawsCredential,
            *mut c_char,
            usize,
        ) -> c_int,
    >,
    destroy: Option<extern "C" fn(*mut c_void)>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LibawsRetryPolicy {
    max_attempts: u32,
    backoff_base_ms: u32,
    connect_timeout_sec: c_long,
    total_timeout_sec: c_long,
}

#[repr(C)]
struct LibawsCtxConfig {
    provider: LibawsCredentialProvider,
    endpoint_override: *const c_char,
    ca_bundle_path: *const c_char,
    imds_endpoint: *const c_char,
    retry: LibawsRetryPolicy,
}

#[repr(C)]
struct LibawsHeader {
    name: *mut c_char,
    value: *mut c_char,
}

#[repr(C)]
struct LibawsResp {
    status: c_long,
    headers: *mut LibawsHeader,
    header_count: usize,
    body: *mut c_char,
    body_len: usize,
    json: *mut c_void,
}

#[repr(C)]
struct LibawsReq {
    service: *const c_char,
    region: *const c_char,
    method: *const c_char,
    path: *const c_char,
    query: *const c_char,
    body: *const c_void,
    body_len: usize,
    content_type: *const c_char,
    host: *const c_char,
    unsigned_payload: c_int,
    extra_headers: *const *const c_char,
    extra_header_count: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AwsError {
    pub http_status: c_long,
    pub code: [c_char; LIBAWS_ERROR_CODE_LEN],
    pub message: [c_char; LIBAWS_ERROR_MESSAGE_MAX],
    pub request_id: [c_char; LIBAWS_REQUEST_ID_MAX],
}

impl Default for AwsError {
    fn default() -> Self {
        Self {
            http_status: 0,
            code: [0; LIBAWS_ERROR_CODE_LEN],
            message: [0; LIBAWS_ERROR_MESSAGE_MAX],
            request_id: [0; LIBAWS_REQUEST_ID_MAX],
        }
    }
}

fn fixed_c_to_string(buf: &[c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

impl AwsError {
    pub fn code(&self) -> String {
        fixed_c_to_string(&self.code)
    }

    pub fn message(&self) -> String {
        fixed_c_to_string(&self.message)
    }

    pub fn request_id(&self) -> String {
        fixed_c_to_string(&self.request_id)
    }
}

#[repr(C)]
struct LibawsEc2TerminateEntry {
    instance_id: [c_char; 64],
    state: [c_char; 32],
}

#[repr(C)]
struct LibawsEc2TerminateResult {
    items: *mut LibawsEc2TerminateEntry,
    count: usize,
    dry_run_confirmed: c_int,
}

#[repr(C)]
struct LibawsSsmParameter {
    name: *mut c_char,
    type_: *mut c_char,
    value: *mut c_char,
    arn: *mut c_char,
    data_type: *mut c_char,
    version: c_long,
    last_modified: [c_char; 64],
}

#[repr(C)]
struct LibawsSsmPutParameterResult {
    version: c_long,
    tier: [c_char; LIBAWS_SSM_PARAM_TIER_MAX],
}

unsafe extern "C" {
    fn libaws_ctx_create(out: *mut *mut LibawsCtx, config: *const LibawsCtxConfig) -> c_int;
    fn libaws_ctx_destroy(ctx: *mut LibawsCtx);

    fn libaws_credential_set(
        out: *mut LibawsCredential,
        access_key: *const c_char,
        secret_key: *const c_char,
        session_token: *const c_char,
        expiration_epoch: i64,
    ) -> c_int;
    fn libaws_credential_set_error(err: *mut c_char, err_cap: usize, message: *const c_char);

    fn libaws_credential_provider_static(
        out: *mut LibawsCredentialProvider,
        access_key: *const c_char,
        secret_key: *const c_char,
        session_token: *const c_char,
        expiration_epoch: i64,
    ) -> c_int;
    fn libaws_credential_provider_profile(
        out: *mut LibawsCredentialProvider,
        path: *const c_char,
        profile: *const c_char,
    ) -> c_int;
    fn libaws_credential_provider_imdsv2(
        out: *mut LibawsCredentialProvider,
        endpoint_override: *const c_char,
    ) -> c_int;

    fn libaws_request(ctx: *mut LibawsCtx, req: *const LibawsReq, resp: *mut LibawsResp) -> c_int;
    fn libaws_resp_free(resp: *mut LibawsResp);
    fn libaws_resp_header(resp: *const LibawsResp, name: *const c_char) -> *const c_char;
    fn libaws_resp_error_info(resp: *const LibawsResp, out: *mut AwsError) -> c_int;

    fn libaws_crypto_sha256(data: *const c_void, len: usize, out: *mut u8);
    fn libaws_crypto_hmac_sha256(
        key: *const u8,
        key_len: usize,
        data: *const c_void,
        len: usize,
        out: *mut u8,
    );
    fn libaws_sigv4_sign(
        service: *const c_char,
        region: *const c_char,
        host: *const c_char,
        method: *const c_char,
        canonical_uri: *const c_char,
        canonical_query: *const c_char,
        payload_hash_or_null: *const c_char,
        amz_date: *const c_char,
        amz_date_stamp: *const c_char,
        access_key: *const c_char,
        secret_key: *const c_char,
        session_token_or_null: *const c_char,
        out_authorization: *mut c_char,
    ) -> c_int;
    fn libaws_sigv4_sign_with_headers(
        service: *const c_char,
        region: *const c_char,
        host: *const c_char,
        method: *const c_char,
        canonical_uri: *const c_char,
        canonical_query: *const c_char,
        payload_hash_or_null: *const c_char,
        amz_date: *const c_char,
        amz_date_stamp: *const c_char,
        access_key: *const c_char,
        secret_key: *const c_char,
        session_token_or_null: *const c_char,
        extra_headers: *const *const c_char,
        extra_header_count: usize,
        out_authorization: *mut c_char,
    ) -> c_int;

    fn libaws_ec2_client_init(
        out: *mut *mut LibawsEc2Client,
        aws: *mut LibawsCtx,
        region: *const c_char,
    ) -> c_int;
    fn libaws_ec2_client_free(client: *mut LibawsEc2Client);
    fn libaws_ec2_terminate_instances(
        client: *mut LibawsEc2Client,
        instance_ids: *const *const c_char,
        instance_id_count: usize,
        dry_run: c_int,
        out: *mut LibawsEc2TerminateResult,
    ) -> c_int;
    fn libaws_ec2_terminate_instances_dry_run(
        client: *mut LibawsEc2Client,
        instance_ids: *const *const c_char,
        instance_id_count: usize,
        error_out: *mut AwsError,
    ) -> c_int;
    fn libaws_ec2_terminate_result_free(result: *mut LibawsEc2TerminateResult);

    fn libaws_imdsv2_get_instance_id(
        ctx: *mut LibawsCtx,
        out: *mut c_char,
        out_cap: usize,
    ) -> c_int;
    fn libaws_imdsv2_get_region(ctx: *mut LibawsCtx, out: *mut c_char, out_cap: usize) -> c_int;

    fn libaws_ssm_client_init(
        out: *mut *mut LibawsSsmClient,
        aws: *mut LibawsCtx,
        region: *const c_char,
    ) -> c_int;
    fn libaws_ssm_client_free(client: *mut LibawsSsmClient);
    fn libaws_ssm_get_parameter(
        client: *mut LibawsSsmClient,
        name: *const c_char,
        with_decryption: c_int,
        out: *mut LibawsSsmParameter,
    ) -> c_int;
    fn libaws_ssm_parameter_free(parameter: *mut LibawsSsmParameter);
    fn libaws_ssm_put_parameter(
        client: *mut LibawsSsmClient,
        name: *const c_char,
        value: *const c_char,
        parameter_type: *const c_char,
        overwrite: c_int,
        out: *mut LibawsSsmPutParameterResult,
    ) -> c_int;

    fn libaws_cloudfront_client_init(
        out: *mut *mut LibawsCloudfrontClient,
        aws: *mut LibawsCtx,
    ) -> c_int;
    fn libaws_cloudfront_client_free(client: *mut LibawsCloudfrontClient);
    fn libaws_cloudfront_create_invalidation(
        client: *mut LibawsCloudfrontClient,
        distribution_id: *const c_char,
        caller_reference: *const c_char,
        paths: *const *const c_char,
        path_count: usize,
        out: *mut LibawsCloudfrontInvalidation,
    ) -> c_int;
    fn libaws_cloudfront_get_invalidation(
        client: *mut LibawsCloudfrontClient,
        distribution_id: *const c_char,
        invalidation_id: *const c_char,
        out: *mut LibawsCloudfrontInvalidation,
    ) -> c_int;
    fn libaws_cloudfront_wait_for_invalidation(
        client: *mut LibawsCloudfrontClient,
        distribution_id: *const c_char,
        invalidation_id: *const c_char,
        attempts: c_int,
        interval_sec: c_int,
        timed_out: *mut c_int,
        out: *mut LibawsCloudfrontInvalidation,
    ) -> c_int;

}

fn to_cstring(value: &str) -> Result<CString, i32> {
    CString::new(value).map_err(|_| 22)
}

fn c_ptr_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
    pub expiration_epoch: i64,
}

struct CustomProviderState {
    callback: Box<dyn FnMut() -> Result<Credential, String> + Send>,
}

extern "C" fn custom_get_credentials(
    _ctx: *mut LibawsCtx,
    opaque: *mut c_void,
    out: *mut LibawsCredential,
    err: *mut c_char,
    err_cap: usize,
) -> c_int {
    if opaque.is_null() || out.is_null() {
        return 22;
    }
    let state = unsafe { &mut *(opaque as *mut CustomProviderState) };
    let result = catch_unwind(AssertUnwindSafe(|| (state.callback)()));
    let outcome = match result {
        Ok(value) => value,
        Err(_) => {
            let msg = b"rust provider panicked\0";
            if !err.is_null() && err_cap > 0 {
                let cap = err_cap.min(msg.len());
                unsafe {
                    ptr::copy_nonoverlapping(msg.as_ptr() as *const c_char, err, cap);
                    *err.add(cap - 1) = 0;
                }
            }
            return 14;
        }
    };
    match outcome {
        Ok(cred) => {
            let access = match to_cstring(&cred.access_key) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let secret = match to_cstring(&cred.secret_key) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let token = match cred.session_token.as_deref() {
                Some(v) => match to_cstring(v) {
                    Ok(v) => Some(v),
                    Err(e) => return e,
                },
                None => None,
            };
            let token_ptr = token.as_ref().map_or(ptr::null(), |v| v.as_ptr());
            unsafe {
                libaws_credential_set(
                    out,
                    access.as_ptr(),
                    secret.as_ptr(),
                    token_ptr,
                    cred.expiration_epoch,
                )
            }
        }
        Err(message) => {
            let clean: String = message.chars().filter(|c| *c != '\0').collect();
            if let Ok(c_message) = CString::new(clean) {
                unsafe { libaws_credential_set_error(err, err_cap, c_message.as_ptr()) };
            }
            13
        }
    }
}

extern "C" fn custom_destroy(opaque: *mut c_void) {
    if opaque.is_null() {
        return;
    }
    unsafe {
        drop(Box::from_raw(opaque as *mut CustomProviderState));
    }
}

pub struct Provider {
    raw: LibawsCredentialProvider,
    transferred: bool,
}

impl Provider {
    fn from_raw(raw: LibawsCredentialProvider) -> Self {
        Self {
            raw,
            transferred: false,
        }
    }

    pub fn static_credentials(
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
        expiration_epoch: i64,
    ) -> Result<Self, i32> {
        let access = to_cstring(access_key)?;
        let secret = to_cstring(secret_key)?;
        let token = match session_token {
            Some(v) => Some(to_cstring(v)?),
            None => None,
        };
        let mut raw = LibawsCredentialProvider {
            state: ptr::null_mut(),
            get_credentials: None,
            destroy: None,
        };
        let rc = unsafe {
            libaws_credential_provider_static(
                &mut raw,
                access.as_ptr(),
                secret.as_ptr(),
                token.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                expiration_epoch,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok(Self::from_raw(raw))
    }

    pub fn profile(path: &str, profile: &str) -> Result<Self, i32> {
        let path = to_cstring(path)?;
        let profile = to_cstring(profile)?;
        let mut raw = LibawsCredentialProvider {
            state: ptr::null_mut(),
            get_credentials: None,
            destroy: None,
        };
        let rc = unsafe {
            libaws_credential_provider_profile(&mut raw, path.as_ptr(), profile.as_ptr())
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok(Self::from_raw(raw))
    }

    pub fn imdsv2(endpoint_override: Option<&str>) -> Result<Self, i32> {
        let endpoint = match endpoint_override {
            Some(v) => Some(to_cstring(v)?),
            None => None,
        };
        let mut raw = LibawsCredentialProvider {
            state: ptr::null_mut(),
            get_credentials: None,
            destroy: None,
        };
        let rc = unsafe {
            libaws_credential_provider_imdsv2(
                &mut raw,
                endpoint.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok(Self::from_raw(raw))
    }

    pub fn custom<F>(callback: F) -> Self
    where
        F: FnMut() -> Result<Credential, String> + Send + 'static,
    {
        let state = Box::new(CustomProviderState {
            callback: Box::new(callback),
        });
        let raw = LibawsCredentialProvider {
            state: Box::into_raw(state) as *mut c_void,
            get_credentials: Some(custom_get_credentials),
            destroy: Some(custom_destroy),
        };
        Self::from_raw(raw)
    }

    fn transfer(&mut self) -> LibawsCredentialProvider {
        self.transferred = true;
        LibawsCredentialProvider {
            state: self.raw.state,
            get_credentials: self.raw.get_credentials,
            destroy: self.raw.destroy,
        }
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        if !self.transferred {
            if let Some(destroy) = self.raw.destroy.take() {
                destroy(self.raw.state);
            }
        }
    }
}

pub struct ContextConfig {
    provider: Option<Provider>,
    endpoint_override: Option<CString>,
    ca_bundle_path: Option<CString>,
    imds_endpoint: Option<CString>,
    retry: LibawsRetryPolicy,
}

impl Default for ContextConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextConfig {
    pub fn new() -> Self {
        Self {
            provider: None,
            endpoint_override: None,
            ca_bundle_path: None,
            imds_endpoint: None,
            retry: LibawsRetryPolicy {
                max_attempts: 0,
                backoff_base_ms: 0,
                connect_timeout_sec: 0,
                total_timeout_sec: 0,
            },
        }
    }

    pub fn provider(mut self, provider: Provider) -> Self {
        self.provider = Some(provider);
        self
    }

    pub fn endpoint_override(mut self, value: &str) -> Result<Self, i32> {
        self.endpoint_override = Some(to_cstring(value)?);
        Ok(self)
    }

    pub fn ca_bundle_path(mut self, value: &str) -> Result<Self, i32> {
        self.ca_bundle_path = Some(to_cstring(value)?);
        Ok(self)
    }

    pub fn imds_endpoint(mut self, value: &str) -> Result<Self, i32> {
        self.imds_endpoint = Some(to_cstring(value)?);
        Ok(self)
    }

    pub fn retry(
        mut self,
        max_attempts: u32,
        backoff_base_ms: u32,
        connect_timeout_sec: i64,
        total_timeout_sec: i64,
    ) -> Self {
        self.retry = LibawsRetryPolicy {
            max_attempts,
            backoff_base_ms,
            connect_timeout_sec,
            total_timeout_sec,
        };
        self
    }
}

pub struct Context {
    raw: *mut LibawsCtx,
}

impl Context {
    pub fn new(mut config: ContextConfig) -> Result<Self, i32> {
        let provider = match config.provider.as_mut() {
            Some(p) => p.transfer(),
            None => LibawsCredentialProvider {
                state: ptr::null_mut(),
                get_credentials: None,
                destroy: None,
            },
        };
        let c_config = LibawsCtxConfig {
            provider,
            endpoint_override: config
                .endpoint_override
                .as_ref()
                .map_or(ptr::null(), |v| v.as_ptr()),
            ca_bundle_path: config
                .ca_bundle_path
                .as_ref()
                .map_or(ptr::null(), |v| v.as_ptr()),
            imds_endpoint: config
                .imds_endpoint
                .as_ref()
                .map_or(ptr::null(), |v| v.as_ptr()),
            retry: config.retry,
        };
        let mut raw = ptr::null_mut();
        let rc = unsafe { libaws_ctx_create(&mut raw, &c_config) };
        if rc != 0 {
            return Err(rc);
        }
        Ok(Self { raw })
    }

    pub fn request(&self, request: &Request) -> Result<Response, i32> {
        let mut resp = LibawsResp {
            status: 0,
            headers: ptr::null_mut(),
            header_count: 0,
            body: ptr::null_mut(),
            body_len: 0,
            json: ptr::null_mut(),
        };
        let rc = request.with_c_req(|c_req| unsafe {
            libaws_request(self.raw, c_req, &mut resp)
        });
        let response = Response { raw: resp };
        if rc != 0 {
            return Err(rc);
        }
        Ok(response)
    }

    pub fn imdsv2_instance_id(&self) -> Result<String, i32> {
        let mut buffer = vec![0u8; 256];
        let rc = unsafe {
            libaws_imdsv2_get_instance_id(
                self.raw,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok(c_string_buffer(&buffer))
    }

    pub fn imdsv2_region(&self) -> Result<String, i32> {
        let mut buffer = vec![0u8; 256];
        let rc = unsafe {
            libaws_imdsv2_get_region(
                self.raw,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok(c_string_buffer(&buffer))
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        unsafe { libaws_ctx_destroy(self.raw) };
    }
}

fn c_string_buffer(buffer: &[u8]) -> String {
    let end = buffer.iter().position(|&b| b == 0).unwrap_or(buffer.len());
    String::from_utf8_lossy(&buffer[..end]).into_owned()
}

pub struct Request {
    service: CString,
    region: CString,
    method: CString,
    path: CString,
    query: Option<CString>,
    body: Vec<u8>,
    content_type: Option<CString>,
    host: Option<CString>,
    unsigned_payload: bool,
    extra_headers: Vec<CString>,
}

impl Request {
    pub fn new(
        service: &str,
        region: &str,
        method: &str,
        path: &str,
    ) -> Result<Self, i32> {
        Ok(Self {
            service: to_cstring(service)?,
            region: to_cstring(region)?,
            method: to_cstring(method)?,
            path: to_cstring(path)?,
            query: None,
            body: Vec::new(),
            content_type: None,
            host: None,
            unsigned_payload: false,
            extra_headers: Vec::new(),
        })
    }

    pub fn query(mut self, value: &str) -> Result<Self, i32> {
        self.query = Some(to_cstring(value)?);
        Ok(self)
    }

    pub fn body(mut self, value: &[u8]) -> Self {
        self.body = value.to_vec();
        self
    }

    pub fn content_type(mut self, value: &str) -> Result<Self, i32> {
        self.content_type = Some(to_cstring(value)?);
        Ok(self)
    }

    pub fn host(mut self, value: &str) -> Result<Self, i32> {
        self.host = Some(to_cstring(value)?);
        Ok(self)
    }

    pub fn unsigned_payload(mut self, enabled: bool) -> Self {
        self.unsigned_payload = enabled;
        self
    }

    pub fn extra_header(mut self, line: &str) -> Result<Self, i32> {
        self.extra_headers.push(to_cstring(line)?);
        Ok(self)
    }

    fn with_c_req<R>(&self, f: impl FnOnce(&LibawsReq) -> R) -> R {
        let header_ptrs: Vec<*const c_char> =
            self.extra_headers.iter().map(|h| h.as_ptr()).collect();
        let c_req = LibawsReq {
            service: self.service.as_ptr(),
            region: self.region.as_ptr(),
            method: self.method.as_ptr(),
            path: self.path.as_ptr(),
            query: self.query.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            body: if self.body.is_empty() {
                ptr::null()
            } else {
                self.body.as_ptr() as *const c_void
            },
            body_len: self.body.len(),
            content_type: self
                .content_type
                .as_ref()
                .map_or(ptr::null(), |v| v.as_ptr()),
            host: self.host.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            unsigned_payload: if self.unsigned_payload { 1 } else { 0 },
            extra_headers: if header_ptrs.is_empty() {
                ptr::null()
            } else {
                header_ptrs.as_ptr()
            },
            extra_header_count: header_ptrs.len(),
        };
        f(&c_req)
    }
}

pub struct Response {
    raw: LibawsResp,
}

impl Response {
    pub fn status(&self) -> i64 {
        self.raw.status as i64
    }

    pub fn body_bytes(&self) -> &[u8] {
        if self.raw.body.is_null() || self.raw.body_len == 0 {
            return &[];
        }
        unsafe { std::slice::from_raw_parts(self.raw.body as *const u8, self.raw.body_len) }
    }

    pub fn body(&self) -> Option<String> {
        if self.raw.body.is_null() {
            return None;
        }
        Some(String::from_utf8_lossy(self.body_bytes()).into_owned())
    }

    pub fn header(&self, name: &str) -> Option<String> {
        let name = to_cstring(name).ok()?;
        let value = unsafe { libaws_resp_header(&self.raw, name.as_ptr()) };
        c_ptr_to_string(value)
    }

    pub fn error_info(&self) -> AwsError {
        let mut info = AwsError::default();
        unsafe {
            libaws_resp_error_info(&self.raw, &mut info);
        }
        info
    }
}

impl Drop for Response {
    fn drop(&mut self) {
        unsafe { libaws_resp_free(&mut self.raw) };
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { libaws_crypto_sha256(data.as_ptr() as *const c_void, data.len(), out.as_mut_ptr()) };
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe {
        libaws_crypto_hmac_sha256(
            key.as_ptr(),
            key.len(),
            data.as_ptr() as *const c_void,
            data.len(),
            out.as_mut_ptr(),
        );
    }
    out
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", byte);
    }
    out
}

pub struct SigV4Request<'a> {
    pub service: &'a str,
    pub region: &'a str,
    pub host: &'a str,
    pub method: &'a str,
    pub canonical_uri: &'a str,
    pub canonical_query: &'a str,
    pub payload_hash: Option<&'a str>,
    pub amz_date: &'a str,
    pub amz_date_stamp: &'a str,
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub session_token: Option<&'a str>,
}

pub fn sigv4_sign(request: &SigV4Request<'_>) -> Result<String, i32> {
    sigv4_sign_with_extra_headers(request, &[])
}

pub fn sigv4_sign_with_extra_headers(
    request: &SigV4Request<'_>,
    extra_headers: &[&str],
) -> Result<String, i32> {
    let service = to_cstring(request.service)?;
    let region = to_cstring(request.region)?;
    let host = to_cstring(request.host)?;
    let method = to_cstring(request.method)?;
    let uri = to_cstring(request.canonical_uri)?;
    let query = to_cstring(request.canonical_query)?;
    let payload = match request.payload_hash {
        Some(v) => Some(to_cstring(v)?),
        None => None,
    };
    let amz_date = to_cstring(request.amz_date)?;
    let stamp = to_cstring(request.amz_date_stamp)?;
    let access = to_cstring(request.access_key)?;
    let secret = to_cstring(request.secret_key)?;
    let token = match request.session_token {
        Some(v) => Some(to_cstring(v)?),
        None => None,
    };
    let mut headers = Vec::with_capacity(extra_headers.len());
    for line in extra_headers {
        headers.push(to_cstring(line)?);
    }
    let header_ptrs: Vec<*const c_char> = headers.iter().map(|h| h.as_ptr()).collect();
    let mut out = vec![0 as c_char; 512];
    let rc = unsafe {
        match request.payload_hash {
            _ if extra_headers.is_empty() => libaws_sigv4_sign(
                service.as_ptr(),
                region.as_ptr(),
                host.as_ptr(),
                method.as_ptr(),
                uri.as_ptr(),
                query.as_ptr(),
                payload.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                amz_date.as_ptr(),
                stamp.as_ptr(),
                access.as_ptr(),
                secret.as_ptr(),
                token.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                out.as_mut_ptr(),
            ),
            _ => libaws_sigv4_sign_with_headers(
                service.as_ptr(),
                region.as_ptr(),
                host.as_ptr(),
                method.as_ptr(),
                uri.as_ptr(),
                query.as_ptr(),
                payload.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                amz_date.as_ptr(),
                stamp.as_ptr(),
                access.as_ptr(),
                secret.as_ptr(),
                token.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                if header_ptrs.is_empty() {
                    ptr::null()
                } else {
                    header_ptrs.as_ptr()
                },
                header_ptrs.len(),
                out.as_mut_ptr(),
            ),
        }
    };
    if rc != 0 {
        return Err(rc);
    }
    Ok(c_string_buffer(unsafe {
        std::slice::from_raw_parts(out.as_ptr() as *const u8, out.len())
    }))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminateEntry {
    pub instance_id: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminateResult {
    pub entries: Vec<TerminateEntry>,
    pub dry_run_confirmed: bool,
}

pub struct Ec2Client {
    raw: *mut LibawsEc2Client,
}

impl Ec2Client {
    pub fn new(ctx: &Context, region: &str) -> Result<Self, i32> {
        let region = to_cstring(region)?;
        let mut raw = ptr::null_mut();
        let rc = unsafe { libaws_ec2_client_init(&mut raw, ctx.raw, region.as_ptr()) };
        if rc != 0 {
            return Err(rc);
        }
        Ok(Self { raw })
    }

    pub fn terminate_instances(
        &self,
        instance_ids: &[&str],
        dry_run: bool,
    ) -> Result<TerminateResult, i32> {
        if instance_ids.is_empty() {
            return Err(22);
        }
        let mut ids = Vec::with_capacity(instance_ids.len());
        for id in instance_ids {
            ids.push(to_cstring(id)?);
        }
        let id_ptrs: Vec<*const c_char> = ids.iter().map(|id| id.as_ptr()).collect();
        let mut raw_result = LibawsEc2TerminateResult {
            items: ptr::null_mut(),
            count: 0,
            dry_run_confirmed: 0,
        };
        let rc = unsafe {
            libaws_ec2_terminate_instances(
                self.raw,
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                if dry_run { 1 } else { 0 },
                &mut raw_result,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        let mut entries = Vec::with_capacity(raw_result.count);
        if !raw_result.items.is_null() && raw_result.count > 0 {
            let items = unsafe {
                std::slice::from_raw_parts(raw_result.items, raw_result.count)
            };
            for item in items {
                entries.push(TerminateEntry {
                    instance_id: fixed_c_to_string(&item.instance_id),
                    state: fixed_c_to_string(&item.state),
                });
            }
        }
        let confirmed = raw_result.dry_run_confirmed != 0;
        unsafe { libaws_ec2_terminate_result_free(&mut raw_result) };
        Ok(TerminateResult {
            entries,
            dry_run_confirmed: confirmed,
        })
    }

    pub fn terminate_instances_dry_run(
        &self,
        instance_ids: &[&str],
    ) -> Result<(), (i32, AwsError)> {
        if instance_ids.is_empty() {
            return Err((22, AwsError::default()));
        }
        let mut ids = Vec::with_capacity(instance_ids.len());
        for id in instance_ids {
            match to_cstring(id) {
                Ok(v) => ids.push(v),
                Err(e) => return Err((e, AwsError::default())),
            }
        }
        let id_ptrs: Vec<*const c_char> = ids.iter().map(|id| id.as_ptr()).collect();
        let mut error = AwsError::default();
        let rc = unsafe {
            libaws_ec2_terminate_instances_dry_run(
                self.raw,
                id_ptrs.as_ptr(),
                id_ptrs.len(),
                &mut error,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err((rc, error))
        }
    }
}

impl Drop for Ec2Client {
    fn drop(&mut self) {
        unsafe { libaws_ec2_client_free(self.raw) };
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsmParameter {
    pub name: Option<String>,
    pub parameter_type: Option<String>,
    pub value: Option<String>,
    pub arn: Option<String>,
    pub data_type: Option<String>,
    pub version: i64,
    pub last_modified: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsmPutParameterResult {
    pub version: i64,
    pub tier: String,
}

pub struct SsmClient {
    raw: *mut LibawsSsmClient,
}

impl SsmClient {
    pub fn new(ctx: &Context, region: &str) -> Result<Self, i32> {
        let region = to_cstring(region)?;
        let mut raw = ptr::null_mut();
        let rc = unsafe { libaws_ssm_client_init(&mut raw, ctx.raw, region.as_ptr()) };
        if rc != 0 {
            return Err(rc);
        }
        Ok(Self { raw })
    }

    pub fn get_parameter(
        &self,
        name: &str,
        with_decryption: bool,
    ) -> Result<SsmParameter, i32> {
        let name = to_cstring(name)?;
        let mut raw = LibawsSsmParameter {
            name: ptr::null_mut(),
            type_: ptr::null_mut(),
            value: ptr::null_mut(),
            arn: ptr::null_mut(),
            data_type: ptr::null_mut(),
            version: 0,
            last_modified: [0; 64],
        };
        let rc = unsafe {
            libaws_ssm_get_parameter(
                self.raw,
                name.as_ptr(),
                if with_decryption { 1 } else { 0 },
                &mut raw,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        let param = SsmParameter {
            name: c_ptr_to_string(raw.name),
            parameter_type: c_ptr_to_string(raw.type_),
            value: c_ptr_to_string(raw.value),
            arn: c_ptr_to_string(raw.arn),
            data_type: c_ptr_to_string(raw.data_type),
            version: raw.version as i64,
            last_modified: fixed_c_to_string(&raw.last_modified),
        };
        unsafe { libaws_ssm_parameter_free(&mut raw) };
        Ok(param)
    }

    pub fn put_parameter(
        &self,
        name: &str,
        value: &str,
        parameter_type: &str,
        overwrite: bool,
    ) -> Result<SsmPutParameterResult, i32> {
        let name = to_cstring(name)?;
        let value = to_cstring(value)?;
        let parameter_type = to_cstring(parameter_type)?;
        let mut raw = LibawsSsmPutParameterResult {
            version: 0,
            tier: [0; LIBAWS_SSM_PARAM_TIER_MAX],
        };
        let rc = unsafe {
            libaws_ssm_put_parameter(
                self.raw,
                name.as_ptr(),
                value.as_ptr(),
                parameter_type.as_ptr(),
                if overwrite { 1 } else { 0 },
                &mut raw,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok(SsmPutParameterResult {
            version: raw.version as i64,
            tier: fixed_c_to_string(&raw.tier),
        })
    }
}

impl Drop for SsmClient {
    fn drop(&mut self) {
        unsafe { libaws_ssm_client_free(self.raw) };
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudFrontInvalidation {
    pub id: String,
    pub status: String,
    pub create_time: String,
    pub caller_reference: String,
    pub completed: bool,
}

impl CloudFrontInvalidation {
    pub fn is_completed(&self) -> bool {
        self.completed
    }
}

fn empty_cloudfront_invalidation_raw() -> LibawsCloudfrontInvalidation {
    LibawsCloudfrontInvalidation {
        id: [0; LIBAWS_CLOUDFRONT_INVALIDATION_ID_MAX],
        status: [0; LIBAWS_CLOUDFRONT_STATUS_MAX],
        create_time: [0; LIBAWS_CLOUDFRONT_CREATE_TIME_MAX],
        caller_reference: [0; LIBAWS_CLOUDFRONT_CALLER_REFERENCE_MAX],
        completed: 0,
    }
}

fn cloudfront_invalidation_from_raw(
    raw: &LibawsCloudfrontInvalidation,
) -> CloudFrontInvalidation {
    CloudFrontInvalidation {
        id: fixed_c_to_string(&raw.id),
        status: fixed_c_to_string(&raw.status),
        create_time: fixed_c_to_string(&raw.create_time),
        caller_reference: fixed_c_to_string(&raw.caller_reference),
        completed: raw.completed != 0,
    }
}

pub struct CloudFrontClient {
    raw: *mut LibawsCloudfrontClient,
}

impl CloudFrontClient {
    pub fn new(ctx: &Context) -> Result<Self, i32> {
        let mut raw = ptr::null_mut();
        let rc = unsafe { libaws_cloudfront_client_init(&mut raw, ctx.raw) };
        if rc != 0 {
            return Err(rc);
        }
        Ok(Self { raw })
    }

    pub fn create_invalidation(
        &self,
        distribution_id: &str,
        caller_reference: &str,
        paths: &[&str],
    ) -> Result<CloudFrontInvalidation, i32> {
        if paths.is_empty() {
            return Err(22);
        }
        let distribution_id = to_cstring(distribution_id)?;
        let caller_reference = to_cstring(caller_reference)?;
        let mut path_strings = Vec::with_capacity(paths.len());
        for path in paths {
            path_strings.push(to_cstring(path)?);
        }
        let path_ptrs: Vec<*const c_char> =
            path_strings.iter().map(|path| path.as_ptr()).collect();
        let mut raw = empty_cloudfront_invalidation_raw();
        let rc = unsafe {
            libaws_cloudfront_create_invalidation(
                self.raw,
                distribution_id.as_ptr(),
                caller_reference.as_ptr(),
                path_ptrs.as_ptr(),
                path_ptrs.len(),
                &mut raw,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok(cloudfront_invalidation_from_raw(&raw))
    }

    pub fn get_invalidation(
        &self,
        distribution_id: &str,
        invalidation_id: &str,
    ) -> Result<CloudFrontInvalidation, i32> {
        let distribution_id = to_cstring(distribution_id)?;
        let invalidation_id = to_cstring(invalidation_id)?;
        let mut raw = empty_cloudfront_invalidation_raw();
        let rc = unsafe {
            libaws_cloudfront_get_invalidation(
                self.raw,
                distribution_id.as_ptr(),
                invalidation_id.as_ptr(),
                &mut raw,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok(cloudfront_invalidation_from_raw(&raw))
    }

    pub fn wait_for_invalidation(
        &self,
        distribution_id: &str,
        invalidation_id: &str,
        attempts: i32,
        interval_sec: i32,
    ) -> Result<(CloudFrontInvalidation, bool), i32> {
        let distribution_id = to_cstring(distribution_id)?;
        let invalidation_id = to_cstring(invalidation_id)?;
        let mut timed_out: c_int = 0;
        let mut raw = empty_cloudfront_invalidation_raw();
        let rc = unsafe {
            libaws_cloudfront_wait_for_invalidation(
                self.raw,
                distribution_id.as_ptr(),
                invalidation_id.as_ptr(),
                attempts,
                interval_sec,
                &mut timed_out,
                &mut raw,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok((cloudfront_invalidation_from_raw(&raw), timed_out != 0))
    }
}

impl Drop for CloudFrontClient {
    fn drop(&mut self) {
        unsafe { libaws_cloudfront_client_free(self.raw) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_hmac_vectors() {
        assert_eq!(
            hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn sigv4_get_vanilla_vector() {
        let request = SigV4Request {
            service: "service",
            region: "us-east-1",
            host: "example.amazonaws.com",
            method: "GET",
            canonical_uri: "/",
            canonical_query: "",
            payload_hash: Some(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            amz_date: "20150830T123600Z",
            amz_date_stamp: "20150830",
            access_key: "AKIDEXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            session_token: None,
        };
        let auth = sigv4_sign(&request).expect("sigv4 signs");
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn context_and_request_builder() {
        let provider = Provider::static_credentials("AKIA", "secret", Some("token"), 0)
            .expect("static provider");
        let config = ContextConfig::new()
            .provider(provider)
            .endpoint_override("http://127.0.0.1:1")
            .expect("endpoint")
            .retry(1, 0, 1, 1);
        let ctx = Context::new(config).expect("context");
        let req = Request::new("ec2", "us-east-1", "GET", "/")
            .expect("request")
            .query("Action=DescribeInstances")
            .expect("query")
            .unsigned_payload(true)
            .extra_header("X-Amz-Test: yes")
            .expect("extra header");
        let result = ctx.request(&req);
        assert!(result.is_err());
    }

    #[test]
    fn custom_provider_can_be_injected() {
        let provider = Provider::custom(|| {
            Ok(Credential {
                access_key: "AKIA".to_string(),
                secret_key: "secret".to_string(),
                session_token: None,
                expiration_epoch: 0,
            })
        });
        let ctx = Context::new(ContextConfig::new().provider(provider));
        assert!(ctx.is_ok());
    }

    unsafe extern "C" {
        fn libaws_ctx_set_request_transport(
            ctx: *mut LibawsCtx,
            transport: Option<
                extern "C" fn(
                    *mut LibawsCtx,
                    *const LibawsReq,
                    *mut LibawsResp,
                    *mut c_void,
                ) -> c_int,
            >,
            ud: *mut c_void,
        );
        fn strdup(s: *const c_char) -> *mut c_char;
    }

    const CF_CREATE_XML: &str = "<Invalidation xmlns=\"http://cloudfront.amazonaws.com/doc/2020-05-31/\"><Id>I2J0I21PCUYOIK</Id><Status>InProgress</Status><CreateTime>2026-12-18T00:00:00.000Z</CreateTime><InvalidationBatch><Paths><Quantity>2</Quantity><Items><Path>/index.html</Path><Path>/old/*</Path></Items></Paths><CallerReference>deploy-123</CallerReference></InvalidationBatch></Invalidation>";
    const CF_COMPLETED_XML: &str = "<Invalidation xmlns=\"http://cloudfront.amazonaws.com/doc/2020-05-31/\"><Id>I2J0I21PCUYOIK</Id><Status>Completed</Status><CreateTime>2026-12-18T00:00:00.000Z</CreateTime><InvalidationBatch><Paths><Quantity>1</Quantity><Items><Path>/old/*</Path></Items></Paths><CallerReference>deploy-123</CallerReference></InvalidationBatch></Invalidation>";
    const CF_NO_SUCH_INVALIDATION_XML: &str = "<ErrorResponse><Error><Type>Sender</Type><Code>NoSuchInvalidation</Code><Message>The specified invalidation does not exist.</Message></Error></ErrorResponse>";

    struct FakeTransportState {
        responses: Vec<(c_long, String)>,
        step_index: usize,
        call_count: usize,
        fail_with: c_int,
        service: String,
        region: String,
        host: String,
        method: String,
        path: String,
        content_type: String,
        body: String,
    }

    impl FakeTransportState {
        fn new(responses: Vec<(c_long, &str)>) -> Self {
            Self {
                responses: responses
                    .into_iter()
                    .map(|(status, body)| (status, body.to_string()))
                    .collect(),
                step_index: 0,
                call_count: 0,
                fail_with: 0,
                service: String::new(),
                region: String::new(),
                host: String::new(),
                method: String::new(),
                path: String::new(),
                content_type: String::new(),
                body: String::new(),
            }
        }
    }

    fn read_c_string(p: *const c_char) -> String {
        if p.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(p) }
                .to_string_lossy()
                .into_owned()
        }
    }

    extern "C" fn fake_transport(
        _ctx: *mut LibawsCtx,
        req: *const LibawsReq,
        resp: *mut LibawsResp,
        ud: *mut c_void,
    ) -> c_int {
        let state = unsafe { &mut *(ud as *mut FakeTransportState) };
        state.call_count += 1;
        let req = unsafe { &*req };
        state.service = read_c_string(req.service);
        state.region = read_c_string(req.region);
        state.host = read_c_string(req.host);
        state.method = read_c_string(req.method);
        state.path = read_c_string(req.path);
        state.content_type = read_c_string(req.content_type);
        state.body = if req.body.is_null() || req.body_len == 0 {
            String::new()
        } else {
            let bytes =
                unsafe { std::slice::from_raw_parts(req.body as *const u8, req.body_len) };
            String::from_utf8_lossy(bytes).into_owned()
        };
        if state.fail_with != 0 {
            return state.fail_with;
        }
        if state.responses.is_empty() {
            return 5;
        }
        let index = if state.step_index < state.responses.len() {
            state.step_index
        } else {
            state.responses.len() - 1
        };
        state.step_index += 1;
        let (status, body) = state.responses[index].clone();
        unsafe {
            (*resp).status = status;
            if !body.is_empty() {
                let c_body = CString::new(body.as_bytes()).unwrap();
                let duplicated = strdup(c_body.as_ptr());
                if duplicated.is_null() {
                    return 12;
                }
                (*resp).body = duplicated;
                (*resp).body_len = body.len();
            }
        }
        0
    }

    fn cloudfront_client_with_fake(
        ctx: &Context,
        state: *mut FakeTransportState,
    ) -> CloudFrontClient {
        unsafe {
            libaws_ctx_set_request_transport(ctx.raw, Some(fake_transport), state as *mut c_void);
        }
        CloudFrontClient::new(ctx).expect("cloudfront client")
    }

    fn ssm_client_with_fake(ctx: &Context, state: *mut FakeTransportState) -> SsmClient {
        unsafe {
            libaws_ctx_set_request_transport(ctx.raw, Some(fake_transport), state as *mut c_void);
        }
        SsmClient::new(ctx, "us-east-1").expect("ssm client")
    }

    #[test]
    fn ssm_put_parameter_with_fake_transport() {
        let mut state = FakeTransportState::new(vec![
            (200, "{\"Version\":2,\"Tier\":\"Standard\"}"),
            (200, "{\"Version\":3}"),
        ]);
        let ctx = Context::new(ContextConfig::new()).expect("context");
        let client = ssm_client_with_fake(&ctx, &mut state);

        let created = client
            .put_parameter("/strimserver/tls/server-key", "secret", "SecureString", false)
            .expect("put parameter");
        assert_eq!(created.version, 2);
        assert_eq!(created.tier, "Standard");
        assert_eq!(state.service, "ssm");
        assert_eq!(state.region, "us-east-1");
        assert_eq!(state.method, "POST");
        assert_eq!(state.path, "/");
        assert_eq!(state.content_type, "");
        assert!(state.body.contains("\"Name\":\"/strimserver/tls/server-key\""));
        assert!(state.body.contains("\"Value\":\"secret\""));
        assert!(state.body.contains("\"Type\":\"SecureString\""));
        assert!(state.body.contains("\"Overwrite\":false"));

        let overwritten = client
            .put_parameter("/strimserver/tls/server-key", "secret2", "SecureString", true)
            .expect("overwrite parameter");
        assert_eq!(overwritten.version, 3);
        assert_eq!(overwritten.tier, "");
        assert!(state.body.contains("\"Value\":\"secret2\""));
        assert!(state.body.contains("\"Overwrite\":true"));
        assert_eq!(state.call_count, 2);
    }

    #[test]
    fn ssm_put_parameter_errors_with_fake_transport() {
        let mut state = FakeTransportState::new(vec![
            (
                400,
                "{\"__type\":\"ParameterAlreadyExists\",\"message\":\"exists\"}",
            ),
            (400, "{\"__type\":\"AccessDeniedException\"}"),
            (200, "{}"),
        ]);
        let ctx = Context::new(ContextConfig::new()).expect("context");
        let client = ssm_client_with_fake(&ctx, &mut state);

        assert_eq!(
            client.put_parameter("/p", "v", "SecureString", false),
            Err(17)
        );
        assert_eq!(
            client.put_parameter("/p", "v", "SecureString", true),
            Err(13)
        );
        assert_eq!(
            client.put_parameter("/p", "v", "SecureString", true),
            Err(74)
        );
        assert_eq!(state.call_count, 3);
        assert_eq!(
            client.put_parameter("no-slash", "v", "SecureString", false),
            Err(22)
        );
        assert_eq!(
            client.put_parameter("/p", "", "SecureString", false),
            Err(22)
        );
        assert_eq!(client.put_parameter("/p", "v", "Secret", false), Err(22));
        assert_eq!(state.call_count, 3);
    }

    #[test]
    fn cloudfront_client_validates_arguments() {
        let ctx = Context::new(ContextConfig::new()).expect("context");
        let client = CloudFrontClient::new(&ctx).expect("client");

        assert_eq!(client.create_invalidation("EDIST", "ref", &[]), Err(22));
        assert_eq!(
            client.create_invalidation("E/1", "ref", &["/index.html"]),
            Err(22)
        );
        assert_eq!(
            client.create_invalidation("EDIST", "ref", &["no-slash"]),
            Err(22)
        );
        assert_eq!(
            client.create_invalidation("EDIST", "", &["/index.html"]),
            Err(22)
        );
        assert_eq!(client.get_invalidation("E/1", "IINV"), Err(22));
        assert_eq!(client.get_invalidation("EDIST", ""), Err(22));
        assert_eq!(
            client.wait_for_invalidation("EDIST", "IINV", 0, 0),
            Err(22)
        );
    }

    #[test]
    fn cloudfront_create_get_and_wait_with_fake_transport() {
        let mut state = FakeTransportState::new(vec![
            (201, CF_CREATE_XML),
            (200, CF_COMPLETED_XML),
            (200, CF_CREATE_XML),
            (200, CF_COMPLETED_XML),
        ]);
        let ctx = Context::new(ContextConfig::new()).expect("context");
        let client = cloudfront_client_with_fake(&ctx, &mut state);

        let created = client
            .create_invalidation("E2QWRUHAPOMQZL", "deploy-123", &["/index.html", "/old/*"])
            .expect("create invalidation");
        assert_eq!(created.id, "I2J0I21PCUYOIK");
        assert_eq!(created.status, "InProgress");
        assert_eq!(created.create_time, "2026-12-18T00:00:00.000Z");
        assert_eq!(created.caller_reference, "deploy-123");
        assert!(!created.completed);
        assert!(!created.is_completed());
        assert_eq!(state.service, "cloudfront");
        assert_eq!(state.region, "us-east-1");
        assert_eq!(state.host, "cloudfront.amazonaws.com");
        assert_eq!(state.method, "POST");
        assert_eq!(
            state.path,
            "/2020-05-31/distribution/E2QWRUHAPOMQZL/invalidation"
        );
        assert_eq!(state.content_type, "application/xml");
        assert!(state.body.contains("<Quantity>2</Quantity>"));
        assert!(state.body.contains("<Path>/index.html</Path>"));
        assert!(state.body.contains("<Path>/old/*</Path>"));
        assert!(state
            .body
            .contains("<CallerReference>deploy-123</CallerReference>"));

        let fetched = client
            .get_invalidation("E2QWRUHAPOMQZL", "I2J0I21PCUYOIK")
            .expect("get invalidation");
        assert_eq!(fetched.status, "Completed");
        assert!(fetched.completed);
        assert!(fetched.is_completed());
        assert_eq!(state.method, "GET");
        assert_eq!(
            state.path,
            "/2020-05-31/distribution/E2QWRUHAPOMQZL/invalidation/I2J0I21PCUYOIK"
        );
        assert_eq!(state.content_type, "");
        assert_eq!(state.body, "");

        let (waited, timed_out) = client
            .wait_for_invalidation("E2QWRUHAPOMQZL", "I2J0I21PCUYOIK", 3, 0)
            .expect("wait invalidation");
        assert!(!timed_out);
        assert_eq!(waited.status, "Completed");
        assert!(waited.completed);
        assert_eq!(state.method, "GET");
        assert_eq!(
            state.path,
            "/2020-05-31/distribution/E2QWRUHAPOMQZL/invalidation/I2J0I21PCUYOIK"
        );
        assert_eq!(state.call_count, 4);
    }

    #[test]
    fn cloudfront_wait_timeout_and_errors_with_fake_transport() {
        let mut timeout_state = FakeTransportState::new(vec![(200, CF_CREATE_XML)]);
        let ctx = Context::new(ContextConfig::new()).expect("context");
        {
            let client = cloudfront_client_with_fake(&ctx, &mut timeout_state);
            let (last, timed_out) = client
                .wait_for_invalidation("EDIST", "IINV", 2, 0)
                .expect("wait timeout");
            assert!(timed_out);
            assert_eq!(last.status, "InProgress");
            assert!(!last.completed);
            assert_eq!(timeout_state.call_count, 2);
        }

        let mut error_state = FakeTransportState::new(vec![(404, CF_NO_SUCH_INVALIDATION_XML)]);
        {
            let client = cloudfront_client_with_fake(&ctx, &mut error_state);
            assert_eq!(client.get_invalidation("EDIST", "IINV"), Err(2));
            assert_eq!(error_state.call_count, 1);
        }

        let mut failure_state = FakeTransportState::new(vec![]);
        failure_state.fail_with = 110;
        {
            let client = cloudfront_client_with_fake(&ctx, &mut failure_state);
            assert_eq!(client.get_invalidation("EDIST", "IINV"), Err(110));
            assert_eq!(failure_state.call_count, 1);
        }
    }
}
