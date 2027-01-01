#!/bin/sh
# Align the sibling cpenc checkout required by libcfs at ../libcpool.
set -eu

usage() {
    cat <<'USAGE'
Usage: scripts/setup-cpenc.sh [options] [PATH]

Ensure the cpenc codec checkout is available at ../libcpool, as required by
the libcfs Makefile.

Options:
  --build      run `make` in the cpenc directory after aligning
  --no-clone   fail instead of cloning cpenc when no checkout is found
  -h, --help   show this help

PATH is an existing cpenc checkout to link as ../libcpool. Without PATH, the
script checks ../libcpool, then ../cpenc, then clones the upstream repository
into ../libcpool.
USAGE
}

build=0
clone=1
src=""

while [ $# -gt 0 ]; do
    case "$1" in
        --build) build=1 ;;
        --no-clone) clone=0 ;;
        -h|--help) usage; exit 0 ;;
        --)
            shift
            if [ $# -gt 0 ]; then
                [ -z "$src" ] || { echo "error: multiple PATH arguments" >&2; exit 2; }
                src=$1
                shift
            fi
            break
            ;;
        -*)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
        *)
            [ -z "$src" ] || { echo "error: multiple PATH arguments" >&2; exit 2; }
            src=$1
            ;;
    esac
    shift
done

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
libcfs_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
parent_dir=$(CDPATH= cd -- "$libcfs_dir/.." && pwd)
target="$parent_dir/libcpool"

is_cpenc() {
    [ -d "$1" ] && [ -f "$1/cpenc.h" ]
}

same_dir() {
    [ -d "$1" ] && [ -d "$2" ] &&
        [ "$(CDPATH= cd -- "$1" && pwd -P)" = "$(CDPATH= cd -- "$2" && pwd -P)" ]
}

link_for() {
    case "$1" in
        "$parent_dir"/*) printf '%s\n' "${1#"$parent_dir"/}" ;;
        *) printf '%s\n' "$1" ;;
    esac
}

# Resolve an explicit PATH or a discovered ../cpenc directory.
resolved=""
if [ -n "$src" ]; then
    if [ ! -d "$src" ]; then
        echo "error: cpenc path does not exist: $src" >&2
        exit 1
    fi
    resolved=$(CDPATH= cd -- "$src" && pwd)
    if ! is_cpenc "$resolved"; then
        echo "error: $resolved does not look like a cpenc checkout (missing cpenc.h)" >&2
        exit 1
    fi
elif is_cpenc "$target"; then
    resolved="$target"
elif [ -L "$target" ] && [ ! -e "$target" ]; then
    echo "removing broken symlink: $target"
    rm -f -- "$target"
elif [ -e "$target" ]; then
    echo "error: $target exists but is not a cpenc checkout (missing cpenc.h)" >&2
    echo "       move it aside or pass an existing cpenc checkout as PATH" >&2
    exit 1
fi

if [ -z "$resolved" ]; then
    sibling="$parent_dir/cpenc"
    if is_cpenc "$sibling"; then
        resolved=$(CDPATH= cd -- "$sibling" && pwd)
    fi
fi

if [ -z "$resolved" ]; then
    if [ "$clone" -eq 0 ]; then
        echo "error: cpenc checkout not found at $target or $parent_dir/cpenc" >&2
        echo "       clone https://github.com/JX-LAB-ORG/cpenc or pass PATH" >&2
        exit 1
    fi
    if ! command -v git >/dev/null 2>&1; then
        echo "error: cpenc checkout not found and git is not installed" >&2
        echo "       clone https://github.com/JX-LAB-ORG/cpenc as $target" >&2
        exit 1
    fi
    echo "cpenc not found; cloning https://github.com/JX-LAB-ORG/cpenc into $target"
    if ! git clone https://github.com/JX-LAB-ORG/cpenc.git "$target"; then
        echo "error: failed to clone cpenc; clone it manually as $target" >&2
        exit 1
    fi
    resolved="$target"
fi

if ! same_dir "$resolved" "$target"; then
    if [ -e "$target" ] || [ -L "$target" ]; then
        echo "error: $target already exists and is not the same cpenc checkout" >&2
        echo "       resolved: $resolved" >&2
        exit 1
    fi
    link_target=$(link_for "$resolved")
    ln -s -- "$link_target" "$target"
    echo "linked $target -> $link_target"
fi

if ! is_cpenc "$target"; then
    echo "error: $target is still not a valid cpenc checkout" >&2
    exit 1
fi

echo "cpenc ready at $target"
if [ "$build" -eq 1 ]; then
    make -C "$target"
else
    echo "next: make -C ../libcpool   (or rerun this script with --build)"
fi
