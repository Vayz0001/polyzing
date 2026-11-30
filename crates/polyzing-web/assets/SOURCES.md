# Vendored assets

Third-party files served from `/assets/` under hashed long-cache names (`crate::assets`). Each
is the unmodified file from the npm package tarball named below. The tarball was checked against
the npm registry's `dist.integrity` (sha512) before the file was taken from it; no build
tooling of either package was run. A test checks that every sha256 here matches the embedded
bytes and the hashed name they are served under.

| File | Package | Version | Published (npm) | Tarball | Path in tarball | Tarball integrity (npm `dist.integrity`) | File sha256 | License |
|---|---|---|---|---|---|---|---|---|
| `htmx-2.0.11.js` | htmx.org | 2.0.11 | 2026-09-22T20:20:43Z | https://registry.npmjs.org/htmx.org/-/htmx.org-2.0.11.tgz | `package/dist/htmx.js` | `sha512-Thx/WtpeOQqSrqBCw/A1cwGJGg4UrVa3+sW0GmrM3p4gJgO89ecH4qtbnyzDDWFvBTqjnIMCgELTNt636dtamA==` | `30612ca7e3d3baf407481f1798281c4481dcb93390a9722d328ce07290250426` | 0BSD |
| `htmx-ext-sse-2.2.4.js` | htmx-ext-sse | 2.2.4 | 2025-10-18T03:35:16Z | https://registry.npmjs.org/htmx-ext-sse/-/htmx-ext-sse-2.2.4.tgz | `package/dist/sse.js` | `sha512-LJmxVhykyflBWgh5PvbRidcyuqMHlgfajmmzumvKctv9puvsufeH6OaejSMZTNTnEI8O2wXXn4ZZtBdpEMqmEQ==` | `3b5992a541619babefc4c169505af474df5c3039da51e59b96ccf9241ecd61d2` | 0BSD |

The unminified builds are vendored so the code can be reviewed as shipped.

`app.css` is PolyZing's own stylesheet, not vendored; its sha256 lives only in `crate::assets`.

## Updating

1. Pick a release published at least 7 days ago.
2. Download the tarball from the registry URL above, and compare its sha512 with the registry's
   `dist.integrity` for that version.
3. Copy the file out of the tarball unchanged, under a name that carries the version.
4. Record the version, publish date, tarball, integrity and the file's sha256 here, and update
   the name and sha256 in `crate::assets` and the script tag in `templates/base.html`.

## Licenses

Both packages are released under the BSD Zero Clause License (0BSD):

> Permission to use, copy, modify, and/or distribute this software for any purpose with or
> without fee is hereby granted.
>
> THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS
> SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE
> AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
> WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
> NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE
> OF THIS SOFTWARE.

htmx.org is copyright its authors (https://github.com/bigskysoftware/htmx); htmx-ext-sse is
copyright (c) 2023 Alexander Petros (https://github.com/bigskysoftware/htmx-extensions).
