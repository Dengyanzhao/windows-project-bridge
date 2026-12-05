#!/bin/bash
set -euo pipefail

repo=$1
if kpsewhich -engine=pdftex -progname=pdflatex -format=fmt pdflatex.fmt >/dev/null 2>&1 &&
   kpsewhich authblk.sty lineno.sty algorithm.sty algpseudocode.sty xurl.sty pdftex.map >/dev/null 2>&1 &&
   command -v bibtex >/dev/null; then
    printf '%s\n' 'TeX Live dependencies are already available.'
    exit 0
fi

packages=()
for archive in "$repo"/*.deb; do
    name=$(dpkg-deb -f "$archive" Package)
    version=$(dpkg-deb -f "$archive" Version)
    existing=$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$name" 2>/dev/null || true)
    if [[ $existing == "installed "* ]] && dpkg --compare-versions "${existing#installed }" ge "$version"; then
        continue
    fi
    packages+=("$archive")
done

if (("${#packages[@]}" > 0)); then
    options=(
        -o Dir::Etc::sourcelist=/dev/null
        -o Dir::Etc::sourceparts=-
        --no-install-recommends --no-remove --yes
    )
    DEBIAN_FRONTEND=noninteractive unshare --net -- apt-get "${options[@]}" install "${packages[@]}"
fi

kpsewhich -engine=pdftex -progname=pdflatex -format=fmt pdflatex.fmt
kpsewhich authblk.sty lineno.sty algorithm.sty algpseudocode.sty xurl.sty pdftex.map
command -v bibtex
