# Browser dependency security triage and Azure lock evidence

## Decision and scope

Hold publication of the source `761dbff360ee3a45821231cc10fce1c9c86fdc97` frontend until the reachable parser/editor/diagram issues and identified KaTeX composition are addressed and verified in a new exact-source Azure run. This review covers all **3 critical package entries in the full audit and all 36 package entries in the omit-dev audit**, including its 24 high, 10 moderate and 2 low entries. The 39 distinct entries are accounted for in the grouped matrix. It is a static source and installed-package dataflow assessment, with primary maintainer/GitHub advisory verification. No malicious payload, local test, local audit, package installation or deployment was performed during triage.

Run **11086 finished failed at 2026-12-07 18:58:35.281749 UTC**, at the Core backup fixture gate. Its successful earlier fixture/advisory-capture stages do not make it a successful release run. Any artifacts from that failed run are failure evidence, not a qualified release candidate. The subsequent lock-only run 11088 generated a candidate but failed its delta gate. After reviewing the six materialized records from the unchanged Tailwind bundle, lock-only run 11091 succeeded with 25 retained offline fixture passes. This revision imports its accepted generated lock. Full verification of the repaired graph and deployment remain pending; lock preparation is not release acceptance.

The selected narrow remediation is:

- `prosemirror-view 1.41.6 → 1.42.3`; also `prosemirror-model 1.25.4 → 1.25.8`, because the patched view requires `^1.25.8`. Keep one model instance shared by Tiptap, state and transform.
- `@xmldom/xmldom 0.8.13 → 0.8.15`, through an exact override; this remains within Mammoth 1.12.0's `^0.8.6` requirement.
- `xlsx 0.18.5 → official SheetJS CE 0.20.3`, retaining imports under the name `xlsx`. Use the exact official URL `https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz`. Its actual archive digest and npm lock integrity were acquired and matched in Azure run 11091; the retained values are recorded below.

The remaining four selected records are:

- `mermaid 11.15.0 → 11.16.1`, which repairs the reachable architecture prototype-pollution and XY rendering loop and includes the fixes for all five reported Mermaid advisories.
- `@mermaid-js/parser 1.1.1 → 1.2.0` and `cytoscape 3.33.1 → 3.33.3`, exact required companions of the patched Mermaid.
- `katex 0.16.38 → 0.16.45`, the compatible version required by Mermaid 11.16.1. This **does not patch** the KaTeX prototype-pollution gadget, whose maintainer patch is 0.18.2. The selected workaround removes the identified reachable pollution writers in Mermaid and SheetJS; its verification remains pending. No unsupported KaTeX 0.18 override is introduced into Mermaid's 0.16 range.

The eight package records are the complete set of intentional dependency changes. Lock-only generation also materializes six exact bundled-child records under the unchanged, already pinned Tailwind WASM parent, as reviewed below. Existing `@chevrotain/types 11.1.2`, `commander 8.3.0`, `dayjs 1.11.20` and `@braintree/sanitize-url 7.1.2` already satisfy the new requirements and must remain unchanged.

The three critical audit entries do not, by themselves, establish a critical vulnerability in the published Python-served static application. Their platform/CI prerequisites and remaining maintenance obligations are recorded below. Likewise, `--omit=dev` is package classification, not proof that code is or is not included in a browser bundle.

**Security acceptance remains false.** The original reports must remain unchanged. New package pins, a generated lock or a successful maintenance job are not a deployment or a successful full release verification.

## Installed-graph readback — Azure 11092

[Run 11092](https://dev.azure.com/abit-consulting/Common/_build/results?buildId=11092&view=results)
used exact source `b3478ac71974c1537426dfb95b501565c4f4a29b` on agent 258.
It finished failed at **2026-12-07 20:09:20.519609 UTC**. Its 27 Pyodide
fixtures passed, dependency installation and both original audit captures
completed, and document-parser fixtures reported **5 passed / 1 failed /
0 skipped**. API verification, downstream suites and the production build were
not executed. It produced no qualified release artifact.

The actual installed graph has **59 full entries** (3 critical, 24 high,
29 moderate, 3 low) and **33 omit-dev entries** (0 critical, 21 high,
9 moderate, 3 low). Compared with 11086, only the `@xmldom/xmldom`,
`prosemirror-view` and `xlsx` entries disappeared; no entry was added.
Mermaid is the sole changed retained entry: all five direct advisories are
absent, while its inherited KaTeX warning remains. Every other retained entry
matches the original report. Counts describe package entries, not distinct
exploits.

Actual package metadata confirms one instance of each of the eight selected
versions. The new Mermaid architecture alignment map uses `Map`; the identified
XY range loop is removed and radar ticks are bounded at 32. Its exported core
and 65 chunks retain the reviewed sanitizer boundaries, and authored application
sanitization is unchanged. This installed-source review identified **no new
reachable blocker**. KaTeX 0.16.45 still reads inherited options; the scoped
writer-removal workaround remains the disposition, not a KaTeX patch or a claim
that every possible pollution source is absent.

The failed ODS fixture exposed a real compatibility change. The previous live
SheetJS 0.18.5 reader accepted an archive without `styles.xml`; the actual 0.20.3
CommonJS and browser entries require that part. The source repair preserves the
patched parser and adds only an in-memory empty-style compatibility path after
its exact missing-styles error and canonical ODS checks. The original styleless
fixture is retained, with further compatibility and error-boundary cases.
No dependency, vendor source or archive bytes are replaced by this adapter.
Its execution still requires a new exact-source Azure run.

Original evidence in the preservation directory listed below remains unchanged:

- `ORCH21_AZURE_FULL_RELEASE_11092_READBACK_20261207.json` — SHA256
  `2294198513bf689c185977408dd92554a344d4ee4bb62f0f1fad73b0453eb3c4`.
- `ORCH21_AZURE_11092_DEPENDENCY_SECURITY_DISPOSITION_20261207.json` — SHA256
  `de473f5224d554e05bf345249344b91027c9182b0dda952369caf338f5208f27`.
- `ORCH21_ODS_PARSER_COMPATIBILITY_11092_20261207.json` — SHA256
  `34d756dd8b603fec7b6273364a99fd7e483dc663c8c01bf23abb87f2b9ff910d`.

**Release security acceptance remains pending.** A successful full run must
bind the fresh installed graph and compatibility results to its actual built
archive and source maps, including the browser resolution of Mammoth/xmldom,
SheetJS, ProseMirror and Mermaid. CI success, publication and authenticated
browser acceptance remain separate outcomes.

## Original evidence

Azure definition 191, run **11086**, agent **258**, npm **11.19.1**, Node **24.22.2**, source **761dbff360ee3a45821231cc10fce1c9c86fdc97**.

Preservation directory:

`/srv/abit-dev-linux/abit-ai/deployment/agentic-orchestration-recovery-20261123/PROMPT_22_PRESERVATION_20261128T165901Z`

| Original file | SHA256 |
|---|---|
| ORCH21_AZURE_11086_NPM_ADVISORY_SUMMARY_20261207.json | 75eafec817c250fe3f06cb56270e3736c16f595e45b6ae943e7405340a2d26bb |
| ORCH21_AZURE_11086_NPM_AUDIT_ALL_20261207.json | eb9134a5b923919af1594bfe04fc1a3bf965169d3b8aedd34d87307496f8122c |
| ORCH21_AZURE_11086_NPM_AUDIT_RUNTIME_20261207.json | 0b5ddc19f63d282b17d730f36c9670e7a5b161ab7c1c0ebbcbc36a6f2133dab3 |

The full audit contains **62** entries: 2 low, 30 moderate, 27 high, 3 critical. The omit-dev audit contains **36**: 2 low, 10 moderate, 24 high, 0 critical. These are original package-level counts, not independent exploit counts.

Source manifest hashes:

- `package.json`: `4cc4f965a8f65e676a5133b58bff1b751f65cba59044ba6a2e6f995014201dc8`
- `package-lock.json`: `377444ce2229a8a2d047414bf9010da8a1c0ab2f0de11991e9ca4992e615aff3`

Installed-package inspection used only the matching CI checkout:

`/dev/shm/orch21-azure-agent-5.282.0/_work/1/s/node_modules`

No inspection of credentials, user conversations, uploaded document contents or business records was needed.

## Lock-generation readback — Azure 11088

Run [11088](https://dev.azure.com/abit-consulting/Common/_build/results?buildId=11088&view=results) used the manual lock-only route on source `2093bb347c1b1c35cb7e4afd2c34e2e1fc79c554` and agent 258. It finished failed at **2026-12-07 19:34:04.198640 UTC**, with `UNREVIEWED_LOCK_ADDITION`. No nonrelease artifact was published. The original rejected candidate was preserved as:

`ORCH21_AZURE_BROWSER_LOCK_11088_REJECTED_CANDIDATE_20261207.json`

SHA256 `d28a2edf7255343eb2a1af58def43981e94c995dddda6361631266c57fbb61b2`; 546,375 bytes.

The actual delta contains exactly eight changed target records plus the root dependency specification; seven removals exclusively belonging to the old SheetJS graph (`adler-32`, `cfb`, `codepage`, `frac`, `ssf`, `wmf`, `word`); and six additional records listed below. No other existing record changed. The source checkout remained on the queued commit, with only its lock modified.

The private fixture and npm logs were no longer present at post-job readback. Although execution reached the later lock-validation boundary, this review does not claim independently retained evidence of all 18 original fixture results. The updated helper preserves verified public fixture/vendor evidence before npm or lock validation; private npm diagnostics and rejected arbitrary-origin locks remain excluded from artifacts. Its fixture suite now contains **25 methods**, pending execution in Azure.

### Existing bundled parent

The parent `node_modules/@tailwindcss/oxide-wasm32-wasi` has an unchanged complete lock record at **4.2.1**. Its full record already declares all six bundled names, their dependency ranges, `dev: true`, `optional: true`, and `cpu: ["wasm32"]`.

- Archive: https://registry.npmjs.org/@tailwindcss/oxide-wasm32-wasi/-/oxide-wasm32-wasi-4.2.1.tgz
- Integrity: `sha512-MGFB5cVPvshR85MTJkEvqDUnuNoysrsRxd6vnk1Lf2tbiqNlXpHYZqkqOQalydienEWOHHFyyuTSYRsLfxFJ2Q==`
- Official version metadata SHA256: `3a2e2d9fbc23bf835e2b9d42b4ddf5befab8e2e9792956d8765da3f9a568a241`.
- Official metadata reports 10,332,986 unpacked bytes / 113 files and no install lifecycle, optional or peer dependency edges.

All added children are directly under that parent's `node_modules/`. Each has exact boolean `dev`, `optional` and `inBundle` flags set to true. Their individual `resolved` and `integrity` fields are absent because their bytes come from the parent archive.

| Bundled child | Exact version | Dependencies |
|---|---|---|
| @emnapi/core | 1.8.1 | @emnapi/wasi-threads 1.1.0; tslib ^2.4.0 |
| @emnapi/runtime | 1.8.1 | tslib ^2.4.0 |
| @emnapi/wasi-threads | 1.1.0 | tslib ^2.4.0 |
| @napi-rs/wasm-runtime | 1.1.1 | @emnapi/core ^1.7.1; @emnapi/runtime ^1.7.1; @tybys/wasm-util ^0.10.1 |
| @tybys/wasm-util | 0.10.1 | tslib ^2.4.0 |
| tslib | 2.8.1 | None |

The complete child records also pin MIT licenses except tslib's 0BSD, and the single existing @napi-rs/wasm-runtime GitHub funding object. Their official version metadata agrees. The helper requires exact complete records, exact paths and the complete unchanged parent record; a missing child, extra child, changed field, nonboolean flag or changed parent fails. Arbitrary `inBundle` records and other missing-origin packages remain rejected.

### Why lock-only npm materialized the children

Installed npm 11.19.1's `@npmcli/arborist/lib/arborist/build-ideal-tree.js` explicitly opens bundled tarballs during complete lock-only generation, passes the parent's existing integrity to pacote extraction, then reads the actual bundled tree. This source was read without executing npm; SHA256:

`1a860c5448c7b65dbd8bb26afab39282b645525f154cfe40b451e4a5dd8cecfa`.

This explains the six additions as metadata for already pinned bundled bytes. No standalone child archive digest is substituted for the digest of those actual bytes. No second archive download was performed during review. The parent and children remain subject to the later full audit/build; this finding grants only the exact lock-normalization allowance.

The pure `reviewed_bundle_record(node, record, packages)` predicate is shared with full advisory capture so that a generic external-origin or `inBundle` exception is unnecessary. It has no filesystem, environment, process or network effects.

## Grouped findings — original 11086 graph

| Locked packages | Release assessment | Evidence and limitation |
|---|---|---|
| `cross-spawn 7.0.6` | Platform prerequisite absent | Windows cmd.exe batch escaping prerequisite is absent on the Linux agent/runtime; used through ESLint/execa/foreground-child/Vitest, not application browser imports. |
| `vitest 1.6.1`; `tinypool 0.8.4` | CI debt; no demonstrated published-runtime path | Only CLI Vitest --run is configured, with no exposed UI/API server. Tinypool remains a Node prototype-pollution-to-execution gadget; no separate pollution/input path was established in this bounded review. Neither is an application runtime import. Coordinated test-stack maintenance remains, not a claim of package safety. |
| `prosemirror-view 1.41.6` | Block publication until repaired | Chat/note rich-text paste reaches parseFromClipboard before the app handlePaste callback. The maintained 1.42.3 patch is required; that version also requires model ^1.25.8, so model1.25.8 is the necessary compatible companion to replace current1.25.4. |
| `xlsx 0.18.5` | Block publication until repaired | Stored/terminal XLS/XLSX/CSV and uploaded ODS bytes are parsed before output sanitization. Official maintained CE>=0.20.2 fixes the reported parser issues; select exact official0.20.3 tarball. There is no patched npm xlsx release. |
| `@xmldom/xmldom 0.8.13` | Block publication until repaired | Mammoth1.12.0 imports this parser in its browser path. DOCX text extraction and preview fallback parse attacker-influenced XML before sanitization. Default parser complexity defects can exhaust/freeze the browser tab. Pin maintained0.8.15, compatible with Mammoth^0.8.6. |
| `dompurify 3.4.11` | Inspected advisory prerequisites absent | Actual browser sinks exist. App, Mermaid exported core+52 chunks and jsPDF HTML plugin do not enable SAFE_FOR_TEMPLATES or the inspected special DOM/parser modes. Mermaid's optional dompurifyConfig is absent from app setup and its directive key schema; jsPDF callers use addImage/text. This is scoped to inspected advisory prerequisites, not a blanket sanitizer approval. |
| `@tiptap/core 3.20.2` | Inspected advisory prerequisites absent | App Markdown uses marked, with no @tiptap/markdown or affected Markdown-helper calls. The inspected mergeAttributes caller receives fixed declared schema attributes through getRenderedAttributes, not arbitrary attribute-object keys. |
| `markdown-it 14.2.0`; `linkify-it 5.0.1` | No inspected application invocation | Installed through prosemirror-markdown1.13.4; source does not import that parser, @tiptap/pm/markdown or defaultMarkdownParser. Tiptap package scan found the unused pm/markdown re-export. No runtime invocation of the reported parser paths was established. |
| `socket.io-client 4.8.3`; `engine.io-client 6.6.6`; `ws 8.21.0` | Node implementation excluded from browser transport | engine.io-client browser mappings replace Node websocket transport in both CJS and ESM with globalThis.WebSocket. ws browser export throws rather than implementing Node ws; Pyodide also maps ws:false. These facts concern the reported Node ws ping/pong defect, not all Socket.IO behavior. |
| `socket.io-parser 4.2.6` | Present; untrusted framing path not established | Parser is actually used in the browser. Its only app connection is same-origin /ws/socket.io. Current live Python server uses JSONOnlyPacket with uses_binary_events=False; no application path was found for arbitrary peer-supplied binary attachment framing. The vulnerable parser should eventually move to4.2.7; this is a transport-trust-scoped finding, not absence. |
| `@huggingface/transformers 3.8.1`; `kokoro-js 1.2.1`; `sharp 0.34.5` | Native implementation excluded from browser build | Browser exports select transformers.web.js; its sharp and onnxruntime-node imports are explicitly ignored. Actual app TTS selects webgpu/wasm. No Node image-processing service is deployed by the static publisher. |
| `@sveltejs/kit 2.68.0`; `devalue 5.8.1` | Affected server features not enabled | adapter-static emits build/; app ssr=false, no server/remote route files and no experimental remoteFunctions flag. No Node SSR/remote-function server is published. The reported Buffer-pool serialization and remote form parsing paths therefore have no demonstrated input path here; devalue client imports are not asserted absent. |
| `brace-expansion 2.1.0`; `immutable 5.1.5`; `nanoid 3.3.11`; `postcss 8.5.14`; `source-map-js 1.2.1`; `vite 5.4.21` | Build tooling; no demonstrated customer runtime sink | Relevant chains are Rollup/glob, Sass and PostCSS. Source has no application imports for these processors; inputs are committed build sources. PostCSS calls nanoid with a fixed6, not attacker-chosen size. Vite's reported high launch-editor issue requires Windows; no Vite dev/preview server is published. |
| `tar 7.5.19` | Install path explicitly skipped | Only parent is onnxruntime-node1.21.0. Its archive download/extraction is an install-time CUDA path; pipeline explicitly sets ONNXRUNTIME_NODE_INSTALL_CUDA=skip. The frontend publisher uses separate guarded Python archive handling. |
| `undici 7.28.0` | Build-only use; affected customer sink not established | Only application-source import is the pinned build downloader's ProxyAgent. Other parent i18next-parser uses Cheerio.load on local content, not Node Cheerio.fromURL; Cheerio's browser export omits that fetch API. Package-specific cache/WebSocket/BalancedPool/custom-TLS paths are not used. Build network and future Node uses remain maintenance scope; no blanket undici security approval. |
| `@rollup/plugin-commonjs 25.0.8`; `@sveltejs/adapter-node 2.1.2`; `glob 8.1.0` | Affected build option not used | Adapter-node is installed but svelte.config.js selects adapter-static. The inspected CommonJS plugin calls glob.sync(pattern) without an ignore option, and the fixed source/Azure paths contain no braces. The reported absolute-ignore/root-brace prerequisite is not present in this build path. |
| `@sveltejs/vite-plugin-svelte 4.0.4`; `@sveltejs/vite-plugin-svelte-inspector 3.0.1`; `esbuild 0.21.5` | Development server not published | These entries inherit Vite/esbuild development-server findings. The inspector is apply:'serve'; the actual workflow produces a static build and publishes no Vite/inspector/esbuild server. Esbuild's reported CORS issue is its serve API, not build/transform. |
| `fflate 0.8.2` | Residual advisory; affected parser not invoked | The only lock parent is jsPDF. Its actual browser entry imports zlibSync only; the inspected calls compress PDF data. No app fflate or unzipSync import was found. The ZIP64/unzipSync defect remains in the installed package, but no reachable extraction path was established. A future ZIP import requires a new review. |
| `mermaid 11.15.0` | Block publication until repaired | Normal untrusted chat/file diagrams reach the architecture groupAlignments prototype writer and XY/radar rendering loops before post-render sanitization. Upgrade to11.16.1 with parser1.2.0/cytoscape3.33.3/KaTeX 0.16.45 required by its metadata. The same patch covers all five reported Mermaid advisories; do not infer separate exploitability for every one. |
| `katex 0.16.38` | Block pending writer mitigation; gadget remains | App math rendering omits an own trust setting and inserts KaTeX HTML; installed settings read inherited options. The currently reachable Mermaid pollution can therefore compose with the gadget. Selected compatible0.16.45 is not the advisory's0.18.2 patch. The maintainer-supported mitigation removes identified pollution writers through the Mermaid and SheetJS fixes; fresh installed-graph/audit verification remains required. |
| `i18next 23.16.8` | Inspected advisory prerequisites absent | Only app call src/lib/i18n/index.ts:33 supplies three arguments. Installed BackendConnector passes both flags undefined at dist/esm/i18next.js:1652; ResourceStore calls deepExtend only at its if(deep) branch (404–405). Neither call sets overwrite=true. Locale dot-path normalization does not set overwrite. |
| `protobufjs 7.6.4` | Inspected advisory prerequisites absent | Only lock parent is onnxruntime-web. Generated ONNX module explicitly requires protobufjs/minimal; model.ts decodes ModelProto binary bytes with a generated schema. Minimal entry contains Reader/Writer/util/rpc/roots, not the reflection parser. No application protobufjs or schema-parser import. |
| `cookie 0.6.0` | Node server serializer not published | Only lock parent is @sveltejs/kit. Actual import is Kit runtime/server/cookie.js; no application import. adapter-static/ssr=false and no server route files mean no Node cookie serializer is published. |

## Concrete browser dataflows

### ProseMirror paste

`src/lib/components/common/RichTextInput.svelte` enables the rich-text editor in normal chat and note inputs. The actual installed `prosemirror-view/src/input.ts` calls `parseFromClipboard` before the application's `handlePaste` callback. Therefore the later app callback does not establish mitigation of the maintainer's HTML-paste XSS. The maintainer patch is 1.42.3; its registry metadata requires model `^1.25.8`.

The existing state 1.4.4 and transform 1.11.0 meet the patched view's other declared requirements. Existing orderedmap 2.1.1 meets model 1.25.8's `^2.0.0` requirement. No generalized editor-stack upgrade is part of this remediation.

### SheetJS document parsing

`src/lib/components/common/FileItemModal.svelte` reads stored spreadsheet bytes. `src/lib/components/chat/FileNav.svelte` and `src/lib/components/chat/Messages/TerminalOutputFile.svelte` parse terminal-provided XLS/XLSX bytes. `src/lib/utils/index.ts` parses uploaded ODS. The reading operation happens before conversion to sanitized HTML. Output sanitization cannot prevent the reported parser prototype-pollution/ReDoS behavior.

The maintainer advisories identify fixes at 0.19.3 and 0.20.2 respectively. The selected 0.20.3 official CE distribution covers both. The older public npm `xlsx` release line does not contain these fixes.

### Mammoth and xmldom

`src/lib/utils/index.ts` invokes Mammoth's `extractRawText` on uploaded DOCX bytes. `DocxPreview.svelte` invokes `docxToHtml.ts` as a fallback, then sanitizes the resulting HTML. Mammoth's actual browser map replaces unzip and document-file helpers only; `lib/xml/xmldom.js` still imports `@xmldom/xmldom` and calls its DOMParser. The reported default XML parser resource-exhaustion paths are reachable before output sanitization. In this deployment the immediate impact is a browser tab freeze/exhaustion, not a demonstrated server RCE.

### Mermaid rendering and KaTeX composition

Untrusted diagram text from normal chat/file rendering reaches Mermaid's architecture parser and XY/radar renderers before `sanitizeSvg` sees the completed output. The architecture alignment map uses a plain object and can write inherited properties; the XY zero-step and radar tick loops can stall rendering. A sanitizer applied afterward cannot stop these operations. Mermaid 11.16.1 is required. The separate configuration-pollution advisory's input path was not established because initialization uses authored configuration. The CSS advisory is covered by the selected patch, but no successful escape or sanitizer mitigation was asserted in this review.

The application KaTeX renderer supplies no own `trust` option and inserts the generated HTML. Its current settings lookup can inherit `trust`; the identified Mermaid writer can therefore supply a truthy value before a later math render. This is a combined path, despite the audit's low rating for the gadget in isolation.

The KaTeX maintainer lists fixing prototype-pollution dependencies as a workaround. The selected Mermaid and SheetJS updates remove the identified writers. Compatible KaTeX 0.16.45 remains affected; it is a dependency companion, not the gadget patch. Fresh installed graph and audit checks must verify the planned writer removal before publication. New pollution writers or attacker-controlled renderer options would invalidate this assessment.

## Indirect-consumer checks

DOMPurify is genuinely used in the browser. The nonblocking classification is limited to the inspected advisory prerequisites. Mermaid 11.15.0 resolves to its exported core module plus 52 chunks. Its sanitizers use default/string output and SVG tag/attribute options; none enables `SAFE_FOR_TEMPLATES`, `IN_PLACE`, DOM-return modes, custom-element handling or XHTML parsing. Its optional `dompurifyConfig` is not set by the app, absent from the configuration-key schema, and removed as an unknown directive key. Attribute hooks preserve link targets and add noopener; they do not perform the detached/custom-element behavior implicated by the inspected advisories. The separate bundled `mermaid.js` file is not the application's resolved entry.

jsPDF 4.2.1's actual browser HTML plugin uses default DOMPurify sanitization. The inspected app PDF callers use `addImage` and `text`, not that HTML method.

The actual Engine.IO package maps both CJS and ESM Node WebSocket modules to the implementation using `globalThis.WebSocket`. `ws/browser.js` does not implement the Node transport. Pyodide also maps `ws:false`. Socket.IO's parser remains present; its connection is same-origin and the current installed Python server uses `JSONOnlyPacket.uses_binary_events = False`. No arbitrary remote frame-header pass-through was established. This does not assert that an independently compromised server could not exercise the parser.

Undici's direct source use is the build downloader's ProxyAgent. The other parent, i18next-parser, calls `Cheerio.load` on local text. Cheerio's Node `fromURL` implementation uses Undici, but this caller does not invoke it and the browser export omits that API. The reviewed downloader does not use Undici cache, WebSocket, BalancedPool or custom TLS option features. Future Node network use requires its own review; the package has not been declared safe generally.

The remaining runtime packages were also traced through their actual consumers. i18next's only app `addResourceBundle` call supplies three arguments; its backend loader passes both deep/overwrite arguments as undefined. The vulnerable nested `deep=true, overwrite=true` combination was not established. Protobufjs is imported by generated ONNX code through `protobufjs/minimal` to decode binary model data with a trusted generated schema; no untrusted `.proto` parser/load call was found. Cookie is imported by Kit's server serializer, which the static Python-served release does not publish.

fflate 0.8.2 remains affected by the reported `unzipSync` malformed-ZIP64 loop. Its only lock parent is jsPDF; the actual browser entry imports `zlibSync` for compression only. This assessment does not authorize adding a ZIP extraction path on the affected version.

The remaining tooling entries are inherited build/development-server chains. CommonJS's inspected `glob.sync(pattern)` call has no absolute ignore option and the fixed source/Azure paths have no braces. The selected adapter is static; the inspector uses `apply: 'serve'`; no Vite or esbuild server is published.

## Additional source evidence

All paths below were read only. `node_modules/` is relative to the exact Azure checkout stated above. Digests bind the inspected old versions, not the proposed future packages.

| Inspected file | SHA256 |
|---|---|
| src/lib/i18n/index.ts | c1953782ab286653ae2829cde396ff4bb2d7652dfd403d55381fd26d3e0f627c |
| node_modules/i18next/dist/esm/i18next.js | 4356b6ea369bc37df422f3859caf603bdc9844672f363e438072053ef5e5e7b6 |
| node_modules/protobufjs/minimal.js | 76af8114bd4fe1bd0b023cbd1a871019b77036282445e37f14071b26fb233920 |
| node_modules/protobufjs/src/index-minimal.js | 6b6436025c7c67c5a0a89d68d4e9e8d788bc944509d8ea650afb6748a89a069d |
| node_modules/onnxruntime-web/lib/onnxjs/model.ts | 4e76583eb7e90326594b43ad9b3e5a9e997758cb07b8017b7ddc5a9fe57c95f6 |
| node_modules/onnxruntime-web/lib/onnxjs/ort-schema/protobuf/onnx.js | b6cb83ec708b51f5bcce8295a2dc1452e430d6c8696db2da68c5233d9359cb3f |
| node_modules/@sveltejs/kit/src/runtime/server/cookie.js | 3e7fb6d765d46ef0cf805b803b38e16b2442f6e18319c6d4e809e3d129bb486e |
| svelte.config.js | ebfedc6328eebe7d00f28e2cd4d1e73272d4af99758fcb143159ace9c6ee0eca |
| src/routes/+layout.js | 4bcddb9162e2e0d32dfa2aae01f69240e8f3f95dddfcb1f249820a63db980b1f |
| node_modules/mermaid/dist/chunks/mermaid.core/architectureDiagram-3BPJPVTR.mjs | 0f85ded872aded96449f03f5bed840cc641b72ef3c16c8c784f7b0f6b5267c4b |
| node_modules/mermaid/dist/chunks/mermaid.core/xychartDiagram-2RQKCTM6.mjs | 91b8c95d906242d504dc3ea3c57eef332e5b4eccadb4332fb40f908b1a724b73 |
| node_modules/mermaid/dist/chunks/mermaid.core/diagram-2AECGRRQ.mjs | 9da3629a6336f5401dde76d1ec0c02d8924f49408b28e7063cc5c6ce5bc2f49d |
| node_modules/katex/dist/katex.mjs | 4c4825f7f5cae77d4f9a6a995ff2ce5d8b3ea1f5eb97e8a302f58d18a5ae22ff |
| src/lib/components/chat/Messages/Markdown/KatexRenderer.svelte | 6af7b54d3fe6d148edebc58c22b9efdf09393cef0f08df77428e8e8a1f774c5d |
| src/lib/utils/index.ts | edde1234dbaef794e5f7171951a520367eb4a933d66813cdd7d6bd270b348329 |
| node_modules/jspdf/dist/jspdf.es.js | 5b7f65fa3928b104febbcc37c7174f8e5aa3b8d9d24d0378a3fecad693d86f76 |
| node_modules/jspdf/dist/jspdf.es.min.js | 761b3a84ae6acc087802bc60672a4092cd1d5b17c809621da37ea26c9224cb83 |
| node_modules/@rollup/plugin-commonjs/dist/es/index.js | 64fee0a43d004f39883b3e131dde0fe1dbd4c8d3a40f720e59c0b6634be76fd8 |
| node_modules/@sveltejs/vite-plugin-svelte-inspector/src/index.js | 808693a4f8add287744614859c39ee9f6f30f2023b738cf61471f338b6fabdb6 |

## Narrow Azure lock workflow

The maintenance route is separate from the normal exact-source test/build job. It requires a manual queue, definition 191, agent 258, the exact non-main branch and literal commit, and the existing tmpfs workspace. It runs only its own offline guard fixtures and a fixed npm lock-only operation with the existing `--force` peer-resolution behavior:

```text
npm install --package-lock-only --ignore-scripts --no-audit --no-fund --force --registry=https://registry.npmjs.org --fetch-retries=0 --fetch-timeout=60000
```

The fixed official SheetJS archive is downloaded with redirects rejected and byte/time bounds, inspected in memory without extraction, and bound by both SHA256 and SHA512 npm integrity to the generated lock. Registry integrity pins for the selected view/model/xmldom/Mermaid/parser/cytoscape/KaTeX versions come from their primary version metadata. The complete decompressed tar stream, including extension headers and padding, is bounded before tarfile parses archive-controlled sizes.

Only the eight necessary existing package records and the root dependency specifications may change. Exactly six reviewed bundled-child records may be materialized under the unchanged Tailwind WASM parent described above; no other addition is accepted. Removals remain limited to dependencies exclusively needed by the old SheetJS package. Shared dependencies, including dev roots, must remain. No extra model copy, unrelated version churn or changed source file other than the lock is accepted.

A successful nonrelease artifact contains the actual validated lock, original offline-fixture log, actual vendor archive/metadata and a source/run/agent/delta summary. Verified fixture logs and verified vendor archive/metadata are emitted as soon as safe, before npm/lock validation. The maintenance publication step must retain those safe original files even if a later guard fails. Unverified fixture output, private npm logs and rejected arbitrary-origin lock bytes are not exported. No maintenance output is a production candidate or release acceptance.

The full audit capture retains registry.npmjs.org origin validation, plus the shared exact bundled-record predicate. After the actual vendor integrity is obtained, the SheetJS allowance must require the exact `node_modules/xlsx` name, version, official URL and integrity. It must not permit arbitrary external packages, broadly trust a new hostname, or accept arbitrary bundled records.

## Accepted Azure lock acquisition

[Manual definition 191, run 11091](https://dev.azure.com/abit-consulting/Common/_build/results?buildId=11091&view=results) succeeded at 2026-12-07 19:58:32.622463 UTC on source `82f80c18ad3f8f12710d6eca9554632244c96350`, tree `3830020ca511802c486fcaf906b322381727f54d`, approved agent 258. The original retained log has all 25 declared fixture methods passed and zero failures/skips; its SHA256 is `2629c023f2be7936a0e6a590e1e9040cde0435c160267cd4c290a5ad8b8bd3da`.

Published nonrelease artifact 6346 is `orch21-browser-dependency-lock-11091`. The accepted lock is 546,375 bytes with SHA256 `d28a2edf7255343eb2a1af58def43981e94c995dddda6361631266c57fbb61b2`: eight selected records plus root changed, seven old-SheetJS-exclusive records removed, and exactly six reviewed nested bundle records materialized. This revision copies those exact generated bytes without editing resolutions.

The official SheetJS 0.20.3 archive is 2,409,319 bytes, SHA256 `8dc73fc3b00203e72d176e85b50938627c7b086e607c682e8d3c22c02bb99fe8`. Its npm integrity is:

```text
sha512-oLDq3jw7AcLqKWH2AhCpVTZl8mf6X2YReP+Neh0SJUzV/BdZYjth94tG5toiMB1PPrYtxOCfaoUCkvtuH+3AJA==
```

The independently read original archive contains 26 members and 8,097,792 decompressed bytes. Its package manifest names `xlsx` 0.20.3 with no dependency edges; that manifest's SHA256 is `bb9458277a69b41a304a89e45f19173ac0d23f2fc296091db49dba3c8b61c546`. No archive content was extracted or executed during the review. The full audit origin allowance now requires the exact xlsx node, version, official URL and this observed integrity. It does not allow other packages from the vendor hostname.

The CLI principal's cloud artifact download was denied. Review and import therefore use the original job-owned files retained in the approved Linux worker's artifact directory, checked against the successful run's original source/helper/test/YAML, fixture, archive and lock digests. The vendor archive and accepted lock are also preserved privately on the host. This is not represented as a verified cloud download. The later frontend publisher still requires its own successful Azure artifact download and identity checks.

## Remaining acceptance work

1. Run the full existing exact-source Azure verification/build with fresh all/runtime advisory captures.
2. Verify all eight selected package records, the single compatible ProseMirror model and absence of old vulnerable duplicate target copies in the actual installed dependency graph. Recheck the KaTeX writer-removal mitigation; do not label KaTeX 0.16.45 patched.
3. Evaluate the new audit delta against these scoped conclusions; unexplained new or still-reachable findings remain a hold.
4. Continue publication through its existing backup, approval, artifact and live-verification gates. Neither this triage nor the maintenance artifact changes those requirements.

All 36 runtime entries and the three full-audit critical entries are now classified. The other full-audit-only lower-severity development entries are outside this bounded review; this is not a general security certification. The grouped nonblocking cases are scoped to this source and deployment topology, and should be reconsidered if new SSR, Node services, Markdown parsers, sanitizer options or untrusted network peers are introduced.

## Primary references

### cross-spawn

- https://github.com/advisories/GHSA-ghv9-86vm-4v8m

### vitest, tinypool

- https://github.com/advisories/GHSA-5xrq-8626-4rwp
- https://github.com/advisories/GHSA-5gmw-xhrv-c9v3
- https://github.com/advisories/GHSA-85c8-ppgw-ccpr

### prosemirror-view

- https://github.com/ProseMirror/prosemirror-view/security/advisories/GHSA-c8x8-7fp4-3x9w
- https://registry.npmjs.org/prosemirror-view/1.42.3

### xlsx

- https://cdn.sheetjs.com/advisories/CVE-2023-30533
- https://cdn.sheetjs.com/advisories/CVE-2024-22363
- https://docs.sheetjs.com/docs/getting-started/installation/nodejs

### @xmldom/xmldom

- https://github.com/advisories/GHSA-965w-775f-mr7g
- https://registry.npmjs.org/@xmldom%2fxmldom/0.8.15

### dompurify

- https://github.com/cure53/DOMPurify/security/advisories/GHSA-hrxw-jjj6-2g2j

### @tiptap/core

- https://github.com/ueberdosis/tiptap/security/advisories/GHSA-j95f-988m-3j2f
- https://github.com/ueberdosis/tiptap/security/advisories/GHSA-cp6q-959q-f8rh

### markdown-it, linkify-it

- https://github.com/advisories/GHSA-gfr2-rv44-r23c
- https://github.com/advisories/GHSA-v245-v573-v5vm

### socket.io-client, engine.io-client, ws

- https://github.com/advisories/GHSA-37g9-w4hg-h9qr

### socket.io-parser

- https://github.com/advisories/GHSA-2m8v-j782-fhvr

### @huggingface/transformers, kokoro-js, sharp

- https://github.com/advisories/GHSA-wq5f-xc86-pv6w

### @sveltejs/kit, devalue

- https://github.com/advisories/GHSA-3r8g-jcqq-3p5j
- https://github.com/sveltejs/devalue/security/advisories/GHSA-j22f-vq7h-c4qm

### brace-expansion, immutable, nanoid, postcss, source-map-js, vite

- https://github.com/advisories/GHSA-q2hr-2g5m-vwhr
- https://github.com/advisories/GHSA-xvcm-6775-5m9r
- https://github.com/advisories/GHSA-2v37-7h3g-55p8
- https://github.com/advisories/GHSA-r28c-9q8g-f849
- https://github.com/advisories/GHSA-68fv-2mgg-jv7q
- https://github.com/advisories/GHSA-587h-7wmj-h5pm

### tar

- https://github.com/advisories/GHSA-7c32-79xj-j3jp

### undici

- https://github.com/advisories/GHSA-xjj6-f33q-929c

## Additional primary references

- https://github.com/advisories/GHSA-c6wh-w8c3-cv3g
- https://github.com/evanw/esbuild/security/advisories/GHSA-67mh-4wv8-2f99
- https://github.com/advisories/GHSA-587h-7wmj-h5pm
- https://github.com/advisories/GHSA-px8p-9vwx-vf98
- https://github.com/advisories/GHSA-c4c3-pg64-4m4v
- https://github.com/advisories/GHSA-6x64-9x62-f2gx
- https://github.com/advisories/GHSA-3rrr-jr9j-h3q3
- https://github.com/advisories/GHSA-2v8p-3f2j-5mp7
- https://github.com/advisories/GHSA-rhh3-jpg6-66xh
- https://github.com/advisories/GHSA-238p-pmpm-9mq7
- https://github.com/advisories/GHSA-6jcc-5g8w-32mx
- https://github.com/advisories/GHSA-j3f2-48v5-ccww
- https://github.com/advisories/GHSA-pxg6-pf52-xh8x

### Bundled lock normalization

- https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/
- https://registry.npmjs.org/@tailwindcss%2foxide-wasm32-wasi/4.2.1
- https://registry.npmjs.org/@emnapi%2fcore/1.8.1
- https://registry.npmjs.org/@emnapi%2fruntime/1.8.1
- https://registry.npmjs.org/@emnapi%2fwasi-threads/1.1.0
- https://registry.npmjs.org/@napi-rs%2fwasm-runtime/1.1.1
- https://registry.npmjs.org/@tybys%2fwasm-util/0.10.1
- https://registry.npmjs.org/tslib/2.8.1
