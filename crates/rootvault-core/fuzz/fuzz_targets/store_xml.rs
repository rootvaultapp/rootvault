//! WebDAV PROPFIND and S3 ListObjectsV2 answers come from the provider (storage attacker).
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootvault_core::store::fuzz_hooks;

fuzz_target!(|data: &[u8]| {
    fuzz_hooks::webdav_multistatus(data);
    fuzz_hooks::s3_xml_texts(data);
});
