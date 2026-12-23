//! The rustls platform verifier needs the app context on Android (design.md §14): the
//! Kotlin side calls `NativeTls.init(context)` once at startup.

#[cfg(target_os = "android")]
mod android {
    use jni::objects::{JClass, JObject};
    use jni::sys::jboolean;
    use jni::EnvUnowned;

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_io_github_rootvaultapp_rootvault_NativeTls_init<'local>(
        mut env: EnvUnowned<'local>,
        _class: JClass<'local>,
        context: JObject<'local>,
    ) -> jboolean {
        env.with_env(|env| -> Result<bool, jni::errors::Error> {
            rustls_platform_verifier::android::init_with_env(env, context)?;
            Ok(true)
        })
        .resolve::<jni::errors::LogErrorAndDefault>()
        .into()
    }
}
