//! @title CrypShift Node.js Build Script (`napi-build`)
//! @author CrypShift Contributors
//! @notice Configures platform-specific linker flags for native Node-API `.node` addons.

fn main() {
    napi_build::setup();
}

