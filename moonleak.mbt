///|
/// Return the current MoonLeak library version.
pub fn version() -> String {
  "0.1.0"
}

///|
test "version returns semver string" {
  assert_eq(version(), "0.1.0")
}
