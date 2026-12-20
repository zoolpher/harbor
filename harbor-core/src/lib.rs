


/*
    normally, Rust scrambles function names internally when compiling
    #[no_mangle] forces Rust to keep the exact name harbor_core_version 
    so our C++ code can find and call it.
*/ 

#[no_mangle]
pub extern "C" fn harbor_core_version() -> u32 {
    1
}