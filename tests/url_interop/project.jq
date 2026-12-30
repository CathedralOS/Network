# Retain source array indexes including comments. An absolute HTTP(S)
# spelling does not require permission or support for its base scheme.
def cases($name; $rows):
  $rows[0] | to_entries[] | select(.value | type == "object") |
  {source: $name, index: .key, input: .value.input, base: (.value.base // ""),
   protocol: .value.protocol, origin: .value.origin, expected:
     (if $name == "urltestdata" then
         if .value.failure then null else (.value.href | split("#")[0]) end
      else .value.output end)} |
  .mode = (if $name != "urltestdata" then "D"
           elif (.input|test("^https?://"; "i")) then "A"
           elif (.base|test("^https?://"; "i")) then "R"
           else "A" end);

cases("urltestdata"; $urls), cases("toascii"; $ascii), cases("IdnaTestV2"; $idna)
