///|
fn approx_eq(a : Double, b : Double, eps~ : Double = 0.0001) -> Bool {
  let diff = a - b
  diff <= eps && diff >= -eps
}

///|
test "shannon entropy edge cases and exact values" {
  assert_true(approx_eq(@entropy.shannon_entropy(""), 0.0))
  assert_true(approx_eq(@entropy.shannon_entropy("a"), 0.0))
  assert_true(approx_eq(@entropy.shannon_entropy("aaaaaaaaaa"), 0.0))
  assert_true(approx_eq(@entropy.shannon_entropy("01"), 1.0))
  assert_true(approx_eq(@entropy.shannon_entropy("0123"), 2.0))
  assert_true(approx_eq(@entropy.shannon_entropy("0123456789abcdef"), 4.0))
}

///|
test "high entropy secret vs low entropy string" {
  let real_like = "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA"
  let dummy_like = "sk-proj-" + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
  assert_true(@entropy.shannon_entropy(real_like) > 4.0)
  assert_true(@entropy.shannon_entropy(dummy_like) < 2.0)
  assert_true(@entropy.meets_threshold(real_like, 3.5))
  assert_false(@entropy.meets_threshold(dummy_like, 3.5))
  assert_true(@entropy.meets_threshold(dummy_like, 0.0))
}

///|
test "charset detection covers all categories" {
  assert_eq(@entropy.detect_charset("deadbeef0123456789ABCDEF"), Hex)
  assert_eq(@entropy.detect_charset("AKIAIOSFODNN7EXAMPLE"), Alphanumeric)
  assert_eq(@entropy.detect_charset("aGVsbG8gd29ybGQ+Lw=="), Base64)
  assert_eq(@entropy.detect_charset("eyJhbGciOiJIUzI1NiJ9_abc-123"), Base64Url)
  assert_eq(
    @entropy.detect_charset("postgres://user:pass@host:5432/db"),
    Generic,
  )
}

///|
test "normalized entropy stays bounded in [0, 1]" {
  assert_true(approx_eq(@entropy.normalized_entropy("0123456789abcdef"), 1.0))
  assert_true(approx_eq(@entropy.normalized_entropy("aaaa"), 0.0))
  let n = @entropy.normalized_entropy("aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0z")
  assert_true(n > 0.7 && n <= 1.0)
}

///|
test "placeholder detection filters dummies without flagging realistic secrets" {
  assert_true(@entropy.is_likely_placeholder("sk-your_api_key_here_12345"))
  assert_true(@entropy.is_likely_placeholder("AKIAEXAMPLE123456789"))
  assert_true(
    @entropy.is_likely_placeholder(
      "ghp_" + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    ),
  )
  assert_true(@entropy.is_likely_placeholder("token_1234567890_secret"))
  assert_true(@entropy.is_likely_placeholder("prefix_abcdefghijk_suffix"))
  assert_false(
    @entropy.is_likely_placeholder("sk-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA"),
  )
  assert_false(@entropy.is_likely_placeholder("AKIA" + "4X9K2M7Q8V3N6P5R"))
  assert_false(
    @entropy.is_likely_placeholder(
      "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK",
    ),
  )
}
