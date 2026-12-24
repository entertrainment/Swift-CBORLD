# Third-party notices

Swift-CBORLD is an independent Swift implementation. It is not endorsed by
Digital Bazaar, the W3C, the IETF, LDC Labs, Subfile, or the other projects
named below.

## Digital Bazaar `cborld`

- Project: <https://github.com/digitalbazaar/cborld>
- License: BSD-3-Clause
- Copyright: 2020-2026 Digital Bazaar, Inc.

Portions of the implementation, compatibility behavior, fixtures, and project
terminology originate from or are derived from the Digital Bazaar CBOR-LD
project. The complete BSD-3-Clause terms governing those portions are retained
in the repository's `LICENSE` file.

## LDC Labs `cbor-ld`

- Project: <https://github.com/ldclabs/cbor-ld>
- Compared version: 0.1.0
- License: MIT
- Copyright: 2026 LDC Labs

The small `cborld-cross-language.json` fixture records CBOR-LD bytes
independently asserted by this Rust implementation. No Rust source or binary is
distributed in this repository.

MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Subfile `cborld`

- Project: <https://github.com/subfile-llc/cborld>
- Compared version: 1.0.0
- License: BSD-3-Clause
- Copyright: 2020-2026 Digital Bazaar, Inc.; 2026 Subfile, LLC

The small `cborld-cross-language.json` fixture records CBOR-LD bytes
independently asserted by this Python implementation. No Python package source
or binary is distributed in this repository. Its BSD-3-Clause requirements are
compatible with, and retained by, this repository's BSD-3-Clause distribution.

## CBOR standards examples

- RFC 8949: <https://www.rfc-editor.org/rfc/rfc8949>
- Community test-vector project: <https://github.com/cbor/test-vectors>

`rfc8949-curated.json` is a small, deliberately varied selection of encoded
values used to test the package's CBOR reader, deterministic writer, malformed
input behavior, and indefinite-length policy. It is not a vendored copy of the
upstream test-vector repository.

## IETF RFC examples and COSE working group examples

The tests of the diagnostic, CDDL, COSE, and MCP modules quote examples and
test vectors from RFC 8949, RFC 8610, RFC 9052, and RFC 8392, each cited
where it is used, and `CBORLDCDDL` embeds the standard prelude of RFC 8610
Appendix D. Code components of IETF documents are provided under the Revised
BSD License described in the IETF Trust's Legal Provisions.

The COSE tests also include a small number of COSE_Sign1 messages and their
`ToBeSign` intermediates from the COSE working group's example repository:

- Project: <https://github.com/cose-wg/Examples>
- License: The Unlicense (public domain dedication)

## Additional comparison oracles

The Interop Lab names the following independent projects as potential oracles
or architecture references. No source or binary from them is distributed in
Swift-CBORLD:

- Iridium CBOR-LD: <https://github.com/filip26/iridium-cbor-ld>, Apache-2.0.
- fxamacker CBOR: <https://github.com/fxamacker/cbor>, MIT.
- anweiss CDDL: <https://github.com/anweiss/cddl>, MIT.

Naming or linking a project does not imply its endorsement of Swift-CBORLD,
SemanticCompute, or the Interop Lab. Executable use requires an immutable pin,
license review, archive checksum, and a separately recorded runtime result.

## CBOR-LD specification

- Specification: <https://digitalbazaar.github.io/cbor-ld-spec/>

Specification names and protocol identifiers are used solely to describe
interoperability.
