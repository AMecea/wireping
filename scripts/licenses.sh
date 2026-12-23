#!/bin/sh
# Prints the licenses and notices of all code from others in the program, taken
# from the module cache. Fails if a module has none. Use: licenses.sh GOOS GOARCH
set -eu
cd "$(dirname "$0")/.."
export CGO_ENABLED=0 GOOS="$1" GOARCH="$2"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# files DIR lists the files with legal text in one directory.
files() {
	find "$1" -maxdepth 1 -type f ! -name '*.go' | grep -iE '/(licen[sc]e|copying|copyright|notice|patents|authors)[^/]*$' | sort
}
# show TITLE prints the files named on its input.
show() {
	printf '\n%s\n%s\n' "================================================================================" "$1"
	while read -r file; do
		printf '\n--- %s\n\n' "$(basename "$file")"
		cat "$file"
	done
}

# One line per linked package: module, version, directories of module and package.
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}} {{$.Dir}}{{end}}{{end}}' ./cmd/wireping > "$tmp/packages"
cut -d' ' -f1-3 "$tmp/packages" | sort -u > "$tmp/modules"

while read -r path version root; do
	files "$root" > "$tmp/files" || true
	grep -qiE '/(licen[sc]e|copying)' "$tmp/files" || { echo "$path $version has no license file" >&2; exit 1; }
	if xargs head -n 10 < "$tmp/files" | grep -q 'Mozilla Public License'; then
		# The module proxy writes capital letters as ! and the small letter.
		printf '  %s %s\n    https://proxy.golang.org/%s/@v/%s.zip\n' "$path" "$version" \
			"$(echo "$path" | sed 's/[A-Z]/!&/g' | tr '[:upper:]' '[:lower:]')" "$version" >> "$tmp/mpl"
	fi
	# Packages can have a license of their own, below the module's.
	awk -v p="$path" '$1 == p { print $4 }' "$tmp/packages" | while read -r dir; do
		while [ "$dir" != "$root" ]; do
			files "$dir" || true
			dir=$(dirname "$dir")
		done
	done | sort -u >> "$tmp/files"
	show "$path $version" < "$tmp/files" >> "$tmp/texts"
done < "$tmp/modules"

cat <<-END
	WirePing for $GOOS/$GOARCH contains the Go standard library and the modules listed
	below, all unchanged, and in its dashboard the packages at the end. Their licenses
	and notices follow.

	These modules are under the Mozilla Public License 2.0. Their source code is
	available at these addresses:

END
cat "$tmp/mpl"
goroot=$(go env GOROOT)
printf '%s\n' "$goroot/LICENSE" "$goroot/PATENTS" | show "Go standard library and runtime, $(go env GOVERSION)"
cat "$tmp/texts" internal/dashboard/licenses.txt
