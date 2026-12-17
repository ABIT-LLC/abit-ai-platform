// Keep SheetJS lazy-loaded by the caller. This adapter changes only the exact
// styleless-ODS failure introduced by the patched parser; it never writes a ZIP.
const ROOT = 'Root Entry/';
const MIME = 'application/vnd.oasis.opendocument.spreadsheet';
const MISSING_STYLES = 'Cannot find file styles.xml in zip';
const EMPTY_STYLES =
	'<?xml version="1.0" encoding="UTF-8"?>' +
	'<office:document-styles xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" office:version="1.2">' +
	'<office:styles/></office:document-styles>';

/**
 * @typedef {{
 *   FullPaths: string[],
 *   FileIndex: Array<{ type: number, content?: Uint8Array | number[] }>
 * }} DecodedZip
 */

/** @param {DecodedZip} container */
function stylelessOds(container) {
	const paths = container?.FullPaths;
	const files = container?.FileIndex;
	if (
		!Array.isArray(paths) ||
		!Array.isArray(files) ||
		paths.length !== files.length ||
		paths[0] !== ROOT ||
		files[0]?.type !== 5
	)
		return false;

	const lowerNames = [];
	const upperNames = [];
	const critical = ['mimetype', 'META-INF/manifest.xml', 'content.xml', 'styles.xml'];
	for (let index = 1; index < paths.length; index++) {
		const path = paths[index];
		if (typeof path !== 'string' || !path.startsWith(ROOT)) return false;
		const name = path.slice(ROOT.length);
		// CFB adds its own fixed marker while decoding; archive-controlled path
		// aliases must not reach CFB.find's case/control-character normalization.
		if (
			!(index === 1 && name === '\u0001Sh33tJ5') &&
			(/[\u0000-\u001f\\]/.test(name) ||
				name
					.replace(/\/$/, '')
					.split('/')
					.some((part) => !part || part === '.' || part === '..'))
		) {
			return false;
		}
		const normalized = name.replace(/\/$/, '');
		const lower = normalized.toLowerCase();
		const upper = normalized.toUpperCase();
		// SheetJS ZIP lookup lowercases paths; CFB.find uppercases them. Match
		// both, including Unicode aliases, before the root-qualified insertion.
		for (const required of critical) {
			if (
				(lower === required.toLowerCase() || upper === required.toUpperCase()) &&
				(required === 'styles.xml' || name !== required)
			)
				return false;
		}
		lowerNames.push(lower);
		upperNames.push(upper);
	}
	if (
		new Set(lowerNames).size !== lowerNames.length ||
		new Set(upperNames).size !== upperNames.length
	)
		return false;

	/** @param {string} name */
	const entry = (name) => {
		const index = paths.indexOf(ROOT + name);
		const file = index > 0 ? files[index] : undefined;
		return file?.type === 2 && (file.content instanceof Uint8Array || Array.isArray(file.content))
			? file.content
			: undefined;
	};
	const mime = entry('mimetype');
	const manifest = entry('META-INF/manifest.xml');
	const content = entry('content.xml');
	// The native ODS parser already validated the manifest before its exact
	// missing-styles error. Older accepted archives may omit the mimetype part.
	const mimeValid =
		!paths.includes(ROOT + 'mimetype') ||
		(mime?.length === MIME.length &&
			Array.from(mime).every((byte, index) => byte === MIME.charCodeAt(index)));
	return Boolean(mimeValid && manifest?.length && content?.length);
}

/**
 * Read through the caller's reviewed SheetJS module, preserving its normal path.
 * @param {typeof import('xlsx')} XLSX
 * @param {ArrayBuffer | Uint8Array} input
 * @param {import('xlsx').ParsingOptions} options
 * @returns {import('xlsx').WorkBook}
 */
export function readSpreadsheet(XLSX, input, options) {
	try {
		return XLSX.read(input, { ...options });
	} catch (original) {
		if (
			!(original instanceof Error) ||
			original.message !== MISSING_STYLES ||
			options?.type !== 'array'
		)
			throw original;

		const bytes =
			input instanceof ArrayBuffer
				? new Uint8Array(input)
				: input instanceof Uint8Array
					? input
					: null;
		if (
			!bytes ||
			bytes.length < 4 ||
			bytes[0] !== 0x50 ||
			bytes[1] !== 0x4b ||
			bytes[2] !== 0x03 ||
			bytes[3] !== 0x04
		)
			throw original;

		/** @type {DecodedZip} */
		let container;
		try {
			// CFB attaches cursor helpers to its input, so decode an independent
			// byte copy, including only a typed view's original offset/length.
			container = XLSX.CFB.read(Uint8Array.from(bytes), { type: 'buffer' });
			if (!stylelessOds(container)) throw original;
			// A full root-qualified name prevents basename matching against a
			// nested styles part. Existing root/case-variant styles were denied.
			XLSX.CFB.utils.cfb_add(
				container,
				ROOT + 'styles.xml',
				Uint8Array.from(EMPTY_STYLES, (character) => character.charCodeAt(0))
			);
		} catch {
			// An unproven archive cannot turn the original reader failure into
			// a different operation, fallback parser, or successful empty result.
			throw original;
		}
		// Both SheetJS 0.20.3 runtime entry points export parse_zip, but its
		// declarations omit it. Keep the assertion local to this inspected API.
		const parser = /** @type {typeof import('xlsx') & {
			parse_zip: (zip: DecodedZip, options: import('xlsx').ParsingOptions) => import('xlsx').WorkBook
		}} */ (XLSX);
		// Parse the in-memory container directly. Preserve every subsequent
		// parser error and avoid mutating the caller's options or archive bytes.
		return parser.parse_zip(container, { ...options });
	}
}
