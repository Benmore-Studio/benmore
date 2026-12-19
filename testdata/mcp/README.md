# Fixed PDF integration fixtures

All documents contain only generated `HELLO WORLD` text. They contain no customer source or credentials. The PDF bytes are fixed test inputs; regeneration is not promised to produce the same bytes because font/rendering and PDF metadata depend on the generator.

| File | SHA-256 |
| --- | --- |
| encrypted_scan.pdf | `4a05bc59e02f85f29dff17d9788af9e79ff5aef559918a6bc2ebec9c1dff0b43` |
| scanned_hello_world.pdf | `db1b03445adb3e6155c71230bbf94af9a8817a2687f1e065fa9f948acd035f4a` |
| scanned_hello_world_rotated.pdf | `670ae1fb9503f50424268bf090544941b8211fa0f310a540cc95be1863408660` |
| scanned_paragraph_rotated_90.pdf | `145b4021144f019e85f2dfa8fe85ee1ba5852261f101dbfe8bceefd0c700f3bb` |
| scanned_paragraph_upside_down.pdf | `c0ea07480305fadf372ec2c99122c6a8a8f681ede75fbb5ed99c469f3ac94354` |
| scanned_hello_world_stamped.pdf | `ff88645747a85f5891ac8280f2d6f10eb957e473d01b59c31a20384dd88fc4c8` |

The normal image-only PDF was created on macOS 26.6.2 from `HELLO WORLD\n`: `cupsfilter -m application/pdf` emitted a Helvetica/Quartz native PDF; Poppler 26.10.0 `pdftoppm -f 1 -l 1 -singlefile -r 180 -png` rasterized it; `sips -s format pdf` wrapped the PNG. Integration tests run isolated `pdftotext` and require zero native text blocks before OCR.

The rotated image-only variant was produced with Ghostscript 10.00.0 `pdfwrite`, `-dAutoRotatePages=/None` and `'<</Orientation 3>> setpagedevice'`. Its landscape page contains a physically rotated raster; decoded image transforms, rendered recognition and pixel boxes are tested. It is not a native-text PDF with a rotation marker standing in for an OCR test.

The stamped variant is `scanned_hello_world.pdf` with one native text line, `RECEIVED STAMP 2026`, drawn at the bottom of the page, clear of the scanned text (pypdf 3.4.1 `merge_page` of a reportlab 3.6.12 overlay). It has three native words on a page whose body is a raster, the case where native text is sparse but the scan still needs OCR.

The oriented variants are generated, not shipped from a scanner: a text page (reportlab 3.6.12, five lines starting `HELLO WORLD`) rendered at 150 dpi grayscale with Poppler 22.12 `pdftoppm`, turned with Pillow, and wrapped with img2pdf 0.4.4 (`--pagesize Letter --fit into`; `Letter^T` for the 90 degree page). `scanned_paragraph_upside_down.pdf` is the page turned 180 degrees; `scanned_paragraph_rotated_90.pdf` is turned 90 degrees counterclockwise, the direction Tesseract does not read without orientation detection (mean word confidence about 44 against about 96 upright). Both have no native text.

The encrypted variant was produced with Ghostscript `pdfwrite`, nonempty disposable user/owner passwords and `-dPermissions=-4`. Extraction without a password must return `ErrIngestEncrypted`, no partial blocks and preserved source identity. Test passwords are not production credentials and are not needed by the rejecting parser.

The generator commands were observed during fixture creation; no generation script is retained. Ghostscript, cupsfilter and sips are fixture-generation tools only, not runtime or production dependencies.

The OCR benchmark (`TestAppMCPPDFOCRBenchmark`) generates its own pages at run time: a native PDF page rendered by Poppler at 200 dpi, degraded in Go with a fixed random seed, and wrapped as an image-only PDF. `ocr_benchmark_baseline.json` holds its scores per Tesseract major version, recorded in a Linux container (aarch64, Ubuntu 22.04 and 24.04 packages) with `BENMORE_OCR_BENCH_UPDATE=1`.
