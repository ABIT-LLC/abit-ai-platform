'use strict';

// Offline compatibility fixtures only. Run in Azure after the reviewed lock update.
// These archives are authored independently of SheetJS/Mammoth writers.
// No network, service, user-document, or production filesystem access.
const assert = require('node:assert/strict');
const test = require('node:test');
const JSZip = require('jszip');
const XLSX = require('xlsx');
const mammoth = require('mammoth');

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
  const workbook = XLSX.read(arrayBuffer(await xlsxFixture()), { type: 'array' });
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
  const sheet = firstSheet(XLSX.read(await xlsxFixture(), { type: 'array' }));
  assert.equal(sheet.A3.v, 'A "quoted", row');
  assert.equal(sheet.B3.v, -7);
  assert.equal(sheet.C3.v, false);
});

test('ODS ArrayBuffer preserves cell types and tab-separated extraction', { timeout: 5000 }, async () => {
  const workbook = XLSX.read(arrayBuffer(await odsFixture()), { type: 'array' });
  assert.deepEqual(workbook.SheetNames, ['Canary']);
  const sheet = firstSheet(workbook);
  assert.deepEqual(XLSX.utils.sheet_to_json(sheet, { header: 1, defval: '' })[1],
    ['São Paulo — مرحبا & <ABiT>', 42.5, true, '']);
  const lines = XLSX.utils.sheet_to_csv(sheet, { FS: '\t' }).split(/\r?\n/);
  assert.equal(lines[0], 'Label\tAmount\tFlag\tBlank');
  assert.equal(lines[1], 'São Paulo — مرحبا & <ABiT>\t42.5\tTRUE\t');
});

test('CSV UTF-8 quoted commas, escaped quotes and multiline cells survive array input', { timeout: 5000 }, () => {
  const bytes = Uint8Array.from(Buffer.from(
    '\uFEFFName,Note,Amount\r\n"ABiT, AI","He said ""Ready""",42.5\r\n' +
    '"مرحبا","first line\r\nsecond line",-7\r\n', 'utf8'));
  const sheet = firstSheet(XLSX.read(arrayBuffer(bytes), { type: 'array' }));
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
