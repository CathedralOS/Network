# Replace only the local package edges in the fixed test projects.
# Preserve the original reach ceiling on each registration.
BEGIN { FS="\"" }
/Source::Path/ {
    path=$2
    if (!sub(/^\.\.\/\.\.\/(\.\.\/)?/,"",path)) exit 1
    if (path !~ /^(protocols|clients|analysis|hosted)\/[a-z0-9_]+$/) exit 1
    build=path "/build.omg"
    name=""
    while ((getline declaration < build)>0) {
        if (declaration ~ /BuildProduct::Package/) {
            split(declaration,parts,"\"")
            name=parts[2]
        }
    }
    close(build)
    if (name !~ /^network_[a-z0-9_]+$/) exit 1
    source="Source::Git { repository: \"https://github.com/CathedralOS/Network.git\", revision: \"" ENVIRON["PIN"] "\", selection: PackageSelection::Named { package: \"" name "\" } }"
    if (!sub(/Source::Path \{ location: "[^"]+" \}/,source)) exit 1
}
{ print }
