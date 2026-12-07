# Keep the breaking changes (level 3) except a new value of the `error` property that is a code this
# pull request adds to contracts/errors.json (a new code is allowed: reference/compatibility.mdx).
($added | split("\n") | map(select(length > 0))) as $new
| [ .[]
    | select(.level == 3)
    | ([.text | capture("^added the new `(?<v>[^`]+)` enum value to the `error` response property")? | .v] | first) as $code
    | select((.id == "response-property-enum-value-added" and $code != null and ($new | index($code)) != null) | not)
  ]
