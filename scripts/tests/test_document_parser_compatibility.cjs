'use strict';

// Offline compatibility fixtures only. Run in Azure after the reviewed lock update.
// These archives are authored independently of SheetJS/Mammoth writers.
// No network, service, user-document, or production filesystem access.
const assert = require('node:assert/strict');
const test = require('node:test');
const JSZip = require('jszip');
const XLSX = require('xlsx');
const mammoth = require('mammoth');

let readSpreadsheet;
let XLSXBrowser;
test.before(async () => {
  ({ readSpreadsheet } = await import('../../src/lib/utils/readSpreadsheet.js'));
  XLSXBrowser = await import('xlsx/xlsx.mjs');
});

const XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
const ZIP_DATE = new Date('2000-01-01T00:00:00Z');

async function archive(entries) {
  const zip = new JSZip();
  for (const [name, content] of entries) {
    zip.file(name, content, { date: ZIP_DATE, compression: 'STORE' });
  }
  return zip.generateAsync({ type: 'uint8array', compression: 'STORE' });
}

const arrayBuffer = (bytes) => Uint8Array.from(bytes).buffer;
const firstSheet = (workbook) => {
  assert.equal(workbook.SheetNames.length, 1);
  return workbook.Sheets[workbook.SheetNames[0]];
};

async function xlsxFixture() {
  return archive([
    ['[Content_Types].xml', XML +
      '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
      '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
      '<Default Extension="xml" ContentType="application/xml"/>' +
      '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
      '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
      '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>' +
      '</Types>'],
    ['_rels/.rels', XML +
      '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>' +
      '</Relationships>'],
    ['xl/workbook.xml', XML +
      '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
      '<sheets><sheet name="Canary" sheetId="1" r:id="rId1"/></sheets></workbook>'],
    ['xl/_rels/workbook.xml.rels', XML +
      '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>' +
      '</Relationships>'],
    ['xl/sharedStrings.xml', XML +
      '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1">' +
      '<si><t>São Paulo — مرحبا &amp; &lt;ABiT&gt;</t></si></sst>'],
    ['xl/worksheets/sheet1.xml', XML +
      '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
      '<dimension ref="A1:D3"/><sheetData>' +
      '<row r="1"><c r="A1" t="inlineStr"><is><t>Label</t></is></c>' +
      '<c r="B1" t="inlineStr"><is><t>Amount</t></is></c>' +
      '<c r="C1" t="inlineStr"><is><t>Flag</t></is></c>' +
      '<c r="D1" t="inlineStr"><is><t>Blank</t></is></c></row>' +
      '<row r="2"><c r="A2" t="s"><v>0</v></c><c r="B2"><v>42.5</v></c><c r="C2" t="b"><v>1</v></c></row>' +
      '<row r="3"><c r="A3" t="inlineStr"><is><t>A &quot;quoted&quot;, row</t></is></c>' +
      '<c r="B3"><v>-7</v></c><c r="C3" t="b"><v>0</v></c></row>' +
      '</sheetData></worksheet>']
  ]);
}

async function odsFixture() {
  return archive([
    ['mimetype', 'application/vnd.oasis.opendocument.spreadsheet'],
    ['META-INF/manifest.xml', XML +
      '<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2">' +
      '<manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/>' +
      '<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>' +
      '</manifest:manifest>'],
    ['content.xml', XML +
      '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" ' +
      'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" ' +
      'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" office:version="1.2">' +
      '<office:body><office:spreadsheet><table:table table:name="Canary">' +
      '<table:table-row>' +
      '<table:table-cell office:value-type="string"><text:p>Label</text:p></table:table-cell>' +
      '<table:table-cell office:value-type="string"><text:p>Amount</text:p></table:table-cell>' +
      '<table:table-cell office:value-type="string"><text:p>Flag</text:p></table:table-cell>' +
      '<table:table-cell office:value-type="string"><text:p>Blank</text:p></table:table-cell>' +
      '</table:table-row><table:table-row>' +
      '<table:table-cell office:value-type="string"><text:p>São Paulo — مرحبا &amp; &lt;ABiT&gt;</text:p></table:table-cell>' +
      '<table:table-cell office:value-type="float" office:value="42.5"><text:p>42.5</text:p></table:table-cell>' +
      '<table:table-cell office:value-type="boolean" office:boolean-value="true"><text:p>TRUE</text:p></table:table-cell>' +
      '<table:table-cell/>' +
      '</table:table-row></table:table></office:spreadsheet></office:body></office:document-content>']
  ]);
}

async function docxFixture() {
  return archive([
    ['[Content_Types].xml', XML +
      '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
      '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
      '<Default Extension="xml" ContentType="application/xml"/>' +
      '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
      '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>' +
      '</Types>'],
    ['_rels/.rels', XML +
      '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>' +
      '</Relationships>'],
    ['word/_rels/document.xml.rels', XML +
      '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' +
      '</Relationships>'],
    ['word/styles.xml', XML +
      '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
      '<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/></w:style></w:styles>'],
    ['word/document.xml', XML +
      '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' +
      '<w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr><w:r><w:t>ABiT offline fixture</w:t></w:r></w:p>' +
      '<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>Ready</w:t></w:r>' +
      '<w:r><w:t xml:space="preserve"> — مرحبا &amp; &lt;safe&gt;</w:t></w:r></w:p>' +
      '<w:p/>' +
      '</w:body></w:document>']
  ]);
}

test('XLSX ArrayBuffer preserves named sheet, shared strings, values and blanks', { timeout: 5000 }, async () => {
  const workbook = readSpreadsheet(XLSX, arrayBuffer(await xlsxFixture()), { type: 'array' });
  assert.deepEqual(workbook.SheetNames, ['Canary']);
  const sheet = firstSheet(workbook);
  assert.equal(sheet.A2.v, 'São Paulo — مرحبا & <ABiT>');
  assert.equal(sheet.B2.t, 'n');
  assert.equal(sheet.B2.v, 42.5);
  assert.equal(sheet.C2.t, 'b');
  assert.equal(sheet.C2.v, true);
  assert.deepEqual(XLSX.utils.sheet_to_json(sheet, { header: 1, defval: '' }), [
    ['Label', 'Amount', 'Flag', 'Blank'],
    ['São Paulo — مرحبا & <ABiT>', 42.5, true, ''],
    ['A "quoted", row', -7, false, '']
  ]);
});

test('XLSX Uint8Array input used by terminal previews preserves numeric and boolean cells', { timeout: 5000 }, async () => {
  const sheet = firstSheet(readSpreadsheet(XLSX, await xlsxFixture(), { type: 'array' }));
  assert.equal(sheet.A3.v, 'A "quoted", row');
  assert.equal(sheet.B3.v, -7);
  assert.equal(sheet.C3.v, false);
});

test('ODS ArrayBuffer preserves cell types and tab-separated extraction', { timeout: 5000 }, async () => {
  const workbook = readSpreadsheet(XLSX, arrayBuffer(await odsFixture()), { type: 'array' });
  assert.deepEqual(workbook.SheetNames, ['Canary']);
  const sheet = firstSheet(workbook);
  assert.deepEqual(XLSX.utils.sheet_to_json(sheet, { header: 1, defval: '' })[1],
    ['São Paulo — مرحبا & <ABiT>', 42.5, true, '']);
  const lines = XLSX.utils.sheet_to_csv(sheet, { FS: '\t' }).split(/\r?\n/);
  assert.equal(lines[0], 'Label\tAmount\tFlag\tBlank');
  assert.equal(lines[1], 'São Paulo — مرحبا & <ABiT>\t42.5\tTRUE\t');
  // The application's lazy import resolves the actual browser ESM export.
  assertOdsValues(readSpreadsheet(XLSXBrowser, arrayBuffer(await odsFixture()), { type: 'array' }));
});

test('CSV UTF-8 quoted commas, escaped quotes and multiline cells survive array input', { timeout: 5000 }, () => {
  const bytes = Uint8Array.from(Buffer.from(
    '\uFEFFName,Note,Amount\r\n"ABiT, AI","He said ""Ready""",42.5\r\n' +
    '"مرحبا","first line\r\nsecond line",-7\r\n', 'utf8'));
  const sheet = firstSheet(readSpreadsheet(XLSX, arrayBuffer(bytes), { type: 'array' }));
  const rows = XLSX.utils.sheet_to_json(sheet, { header: 1, defval: '' });
  assert.deepEqual(rows[0], ['Name', 'Note', 'Amount']);
  assert.deepEqual(rows[1], ['ABiT, AI', 'He said "Ready"', 42.5]);
  assert.equal(rows[2][0], 'مرحبا');
  assert.equal(rows[2][1].replace(/\r\n/g, '\n'), 'first line\nsecond line');
  assert.equal(rows[2][2], -7);
});

test('DOCX raw-text conversion retains Unicode and decoded XML text', { timeout: 5000 }, async () => {
  const result = await mammoth.extractRawText({ buffer: Buffer.from(await docxFixture()) });
  assert.equal(result.value, 'ABiT offline fixture\n\nReady — مرحبا & <safe>\n\n\n\n');
});

test('DOCX HTML conversion retains title, bold, empty paragraphs and escaped text', { timeout: 5000 }, async () => {
  const result = await mammoth.convertToHtml(
    { buffer: Buffer.from(await docxFixture()) },
    {
      ignoreEmptyParagraphs: false,
      includeDefaultStyleMap: true,
      styleMap: ["p[style-name='Title'] => h1.docx-title:fresh"]
    });
  assert.equal(result.value,
    '<h1 class="docx-title">ABiT offline fixture</h1>' +
    '<p><strong>Ready</strong> — مرحبا &amp; &lt;safe&gt;</p><p></p>');
});

const EMPTY_STYLES = XML +
  '<office:document-styles xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" office:version="1.2">' +
  '<office:styles/></office:document-styles>';
const MISSING_STYLES = 'Cannot find file styles.xml in zip';

function put(zip, name, content) {
  zip.file(name, content, { date: ZIP_DATE, compression: 'STORE' });
}

async function changedOds(change) {
  // This ZIP serialization only constructs offline fixtures. The production
  // adapter must parse its copied, in-memory CFB container without serialization.
  const zip = await JSZip.loadAsync(await odsFixture());
  await change(zip);
  return zip.generateAsync({ type: 'uint8array', compression: 'STORE' });
}

async function renamePart(zip, from, to) {
  const content = await zip.file(from).async('uint8array');
  zip.remove(from);
  put(zip, to, content);
}

function assertOdsValues(workbook) {
  assert.deepEqual(workbook.SheetNames, ['Canary']);
  assert.deepEqual(XLSX.utils.sheet_to_json(firstSheet(workbook), { header: 1, defval: '' })[1],
    ['São Paulo — مرحبا & <ABiT>', 42.5, true, '']);
}

function memberBytes(container) {
  return new Map(container.FullPaths.flatMap((path, index) => {
    const file = container.FileIndex[index];
    // Safe cfb_add normalizes decoded ZIP directory metadata from type2 to type1.
    return file.type === 2 && !path.endsWith('/') ? [[path, Array.from(file.content)]] : [];
  }));
}

test('Styled ODS stays on the normal reader path and retains its original styles', { timeout: 5000 }, async () => {
  const bytes = await changedOds(async (zip) => {
    put(zip, 'styles.xml', EMPTY_STYLES);
    const manifest = await zip.file('META-INF/manifest.xml').async('string');
    put(zip, 'META-INF/manifest.xml', manifest.replace('</manifest:manifest>',
      '<manifest:file-entry manifest:full-path="styles.xml" manifest:media-type="text/xml"/>' +
      '</manifest:manifest>'));
  });
  const before = Uint8Array.from(bytes);
  const reader = {
    ...XLSX,
    CFB: { ...XLSX.CFB, read() { assert.fail('normal path must not decode a fallback container'); } },
    parse_zip() { assert.fail('normal path must not invoke the fallback parser'); }
  };
  assertOdsValues(readSpreadsheet(reader, bytes, { type: 'array' }));
  assert.deepEqual(Uint8Array.from(bytes), before);
  assert.equal(await (await JSZip.loadAsync(bytes)).file('styles.xml').async('string'), EMPTY_STYLES);
});

test('Legacy styleless ODS without a mimetype part preserves the accepted manifest and content', { timeout: 5000 }, async () => {
  const bytes = await changedOds((zip) => zip.remove('mimetype'));
  assertOdsValues(readSpreadsheet(XLSX, arrayBuffer(bytes), { type: 'array' }));
});

test('Styleless ODS fallback preserves ArrayBuffer, offset typed-view bytes and caller options', { timeout: 5000 }, async () => {
  const bytes = await odsFixture();
  const whole = arrayBuffer(bytes);
  const backing = new Uint8Array(bytes.length + 16).fill(0xa5);
  backing.set(bytes, 7);
  const view = backing.subarray(7, 7 + bytes.length);
  const cases = [
    { input: whole, backing: new Uint8Array(whole) },
    { input: view, backing }
  ];
  for (const candidate of cases) {
    const before = Uint8Array.from(candidate.backing);
    const options = Object.freeze({ type: 'array', cellDates: false });
    assertOdsValues(readSpreadsheet(XLSX, candidate.input, options));
    assert.deepEqual(candidate.backing, before);
    assert.deepEqual(options, { type: 'array', cellDates: false });
  }
});

test('Fallback inserts only exact root styles and preserves nested styles and opaque members', { timeout: 5000 }, async () => {
  const nested = '<nested-styles>preserve these original bytes</nested-styles>';
  const opaque = Uint8Array.from([0, 1, 2, 0xff, 0x80, 0x7f]);
  const bytes = await changedOds((zip) => {
    put(zip, 'Object 1/styles.xml', nested);
    put(zip, 'Pictures/opaque.bin', opaque);
  });
  let container;
  let before;
  let beforePaths;
  let additions = 0;
  let parsed = 0;
  const reader = {
    ...XLSX,
    write() { assert.fail('adapter must not serialize a workbook'); },
    CFB: {
      ...XLSX.CFB,
      read(input, options) {
        container = XLSX.CFB.read(input, options);
        before = memberBytes(container);
        beforePaths = [...container.FullPaths];
        return container;
      },
      write() { assert.fail('adapter must not serialize a CFB/ZIP container'); },
      utils: {
        ...XLSX.CFB.utils,
        cfb_add(value, name, content) {
          additions++;
          assert.equal(value, container);
          assert.equal(name, 'Root Entry/styles.xml');
          return XLSX.CFB.utils.cfb_add(value, name, content);
        }
      }
    },
    parse_zip(value, options) {
      parsed++;
      assert.equal(value, container);
      const after = memberBytes(value);
      for (const path of beforePaths) assert.ok(value.FullPaths.includes(path), path);
      for (const [path, content] of before) assert.deepEqual(after.get(path), content, path);
      assert.equal(after.size, before.size + 1);
      assert.equal(value.FullPaths.filter((path) => path === 'Root Entry/styles.xml').length, 1);
      assert.deepEqual(after.get('Root Entry/Object 1/styles.xml'), Array.from(Buffer.from(nested)));
      assert.deepEqual(after.get('Root Entry/Pictures/opaque.bin'), Array.from(opaque));
      return XLSX.parse_zip(value, options);
    }
  };
  assertOdsValues(readSpreadsheet(reader, bytes, { type: 'array' }));
  assert.equal(additions, 1);
  assert.equal(parsed, 1);
});

test('Unrelated read errors and unsupported input or ZIP signatures never enter fallback', { timeout: 5000 }, () => {
  const zipHeader = Uint8Array.from([0x50, 0x4b, 0x03, 0x04]);
  const cases = [
    { error: new Error('unrelated parser failure'), input: zipHeader, options: { type: 'array' } },
    { error: new Error(MISSING_STYLES + ' '), input: zipHeader, options: { type: 'array' } },
    { error: MISSING_STYLES, input: zipHeader, options: { type: 'array' } },
    { error: new Error(MISSING_STYLES), input: zipHeader, options: { type: 'buffer' } },
    { error: new Error(MISSING_STYLES), input: new DataView(zipHeader.buffer), options: { type: 'array' } },
    { error: new Error(MISSING_STYLES), input: 'PK\u0003\u0004', options: { type: 'array' } },
    { error: new Error(MISSING_STYLES), input: new Uint8Array(), options: { type: 'array' } },
    { error: new Error(MISSING_STYLES), input: Uint8Array.from([0xd0, 0xcf, 0x11, 0xe0]), options: { type: 'array' } },
    { error: new Error(MISSING_STYLES), input: Uint8Array.from([0x50, 0x4b, 0x05, 0x06]), options: { type: 'array' } }
  ];
  for (const candidate of cases) {
    let reads = 0;
    let decodes = 0;
    const reader = {
      ...XLSX,
      read() { reads++; throw candidate.error; },
      CFB: { ...XLSX.CFB, read() { decodes++; assert.fail('unqualified input must not be decoded'); } },
      parse_zip() { assert.fail('unqualified input must not be parsed again'); }
    };
    assert.throws(() => readSpreadsheet(reader, candidate.input, candidate.options),
      (error) => error === candidate.error);
    assert.equal(reads, 1);
    assert.equal(decodes, 0);
  }
});

test('Wrong MIME and missing or aliased required ODS roots preserve the original error', { timeout: 5000 }, async () => {
  const changes = [
    (zip) => put(zip, 'mimetype', 'application/vnd.oasis.opendocument.text'),
    (zip) => renamePart(zip, 'mimetype', 'MIMETYPE'),
    (zip) => renamePart(zip, 'content.xml', 'Object 1/content.xml'),
    (zip) => renamePart(zip, 'content.xml', 'Content.xml'),
    (zip) => renamePart(zip, 'META-INF/manifest.xml', 'Object 1/META-INF/manifest.xml'),
    (zip) => renamePart(zip, 'META-INF/manifest.xml', 'META-INF/Manifest.xml'),
    (zip) => zip.remove('content.xml'),
    (zip) => zip.remove('META-INF/manifest.xml')
  ];
  for (const change of changes) {
    const bytes = await changedOds(change);
    let original;
    let additions = 0;
    const reader = {
      ...XLSX,
      read(input, options) {
        try { return XLSX.read(input, options); } catch (error) { original = error; throw error; }
      },
      CFB: {
        ...XLSX.CFB,
        utils: { ...XLSX.CFB.utils, cfb_add() { additions++; assert.fail('invalid roots must not be changed'); } }
      },
      parse_zip() { assert.fail('invalid roots must not reach fallback parsing'); }
    };
    assert.throws(() => readSpreadsheet(reader, bytes, { type: 'array' }),
      (error) => original instanceof Error && error === original);
    assert.equal(additions, 0);
  }
});

test('Existing root styles, case and Unicode aliases, duplicates and control names are never changed', { timeout: 5000 }, async () => {
  const cases = [
    { change: (zip) => put(zip, 'styles.xml', EMPTY_STYLES) },
    { change: (zip) => put(zip, 'STYLES.XML', EMPTY_STYLES) },
    { change: (zip) => put(zip, 'alias-placeholder.xml', EMPTY_STYLES), decodedAlias: '\u017ftyles.xml' },
    { change: (zip) => put(zip, 'styles.xml/', '') },
    { change: (zip) => put(zip, 'CONTENT.XML', '<duplicate/>') },
    { change: (zip) => put(zip, 'alias-placeholder.xml', 'original'), decodedAlias: 'm\u0131metype' },
    { change: (zip) => { put(zip, 'other.txt', 'first'); put(zip, 'OTHER.TXT', 'second'); } },
    { change: (zip) => put(zip, '\u0001content.xml', '<control-alias/>') }
  ];
  for (const { change, decodedAlias } of cases) {
    const bytes = await changedOds(change);
    const original = new Error(MISSING_STYLES);
    let additions = 0;
    let aliasesApplied = 0;
    const reader = {
      ...XLSX,
      read() { throw original; },
      CFB: {
        ...XLSX.CFB,
        read(input, options) {
          const container = XLSX.CFB.read(input, options);
          if (decodedAlias) {
            // CFB's current ZIP reader keeps UTF-8 filename bytes as mojibake.
            // Exercise the adapter's decoded-container Unicode contract directly.
            const index = container.FullPaths.indexOf('Root Entry/alias-placeholder.xml');
            assert.ok(index > 0);
            container.FullPaths[index] = 'Root Entry/' + decodedAlias;
            container.FileIndex[index].name = decodedAlias;
            aliasesApplied++;
          }
          return container;
        },
        utils: { ...XLSX.CFB.utils, cfb_add() { additions++; assert.fail('an ambiguous archive must not be changed'); } }
      },
      parse_zip() { assert.fail('an ambiguous archive must not be parsed again'); }
    };
    assert.throws(() => readSpreadsheet(reader, bytes, { type: 'array' }),
      (error) => error === original);
    assert.equal(additions, 0);
    assert.equal(aliasesApplied, decodedAlias ? 1 : 0);
  }
});

test('A fallback CFB decode failure preserves the original missing-styles error', { timeout: 5000 }, async () => {
  const original = new Error(MISSING_STYLES);
  let decodes = 0;
  const reader = {
    ...XLSX,
    read() { throw original; },
    CFB: {
      ...XLSX.CFB,
      read() { decodes++; throw new Error('decode failed'); },
      utils: { ...XLSX.CFB.utils, cfb_add() { assert.fail('decode failure must not add a member'); } }
    },
    parse_zip() { assert.fail('decode failure must not parse an absent container'); }
  };
  const bytes = await odsFixture();
  assert.throws(() => readSpreadsheet(reader, bytes, { type: 'array' }),
    (error) => error === original);
  assert.equal(decodes, 1);
});

test('A qualified fallback parser failure propagates without another retry or empty result', { timeout: 5000 }, async () => {
  const failure = new Error('qualified fallback parser failed');
  let parsed = 0;
  const reader = {
    ...XLSX,
    parse_zip(container) {
      parsed++;
      assert.equal(container.FullPaths.filter((path) => path === 'Root Entry/styles.xml').length, 1);
      throw failure;
    }
  };
  const bytes = await odsFixture();
  assert.throws(() => readSpreadsheet(reader, bytes, { type: 'array' }),
    (error) => error === failure);
  assert.equal(parsed, 1);
});
