# Pin exact WPT indexes so two offsetting count changes cannot hide drift.
group_by([.source,.result])[] |
.[0].source as $name | .[0].result as $result |
map(.index) as $indexes | range(0; length; 20) as $start |
[$name, $result, ($indexes[$start:$start+20] | map(tostring) | join(","))] | @tsv
