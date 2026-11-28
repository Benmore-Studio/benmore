#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
	printf 'Run as root (for example: sudo %s)\n' "$0" >&2
	exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y poppler-utils tesseract-ocr tesseract-ocr-eng tesseract-ocr-osd

# The runtime intentionally reads fixed English and orientation (OSD) data
# paths. Ubuntu 22.04 packages Tesseract 4 data below 4.00; copy those packaged
# files to the fixed runtime paths instead of making runtime discovery depend
# on distro layout.
fixed_dir=/usr/share/tesseract-ocr/5/tessdata
tesseract_version="$(/usr/bin/tesseract --version | head -n 1)"
case "$tesseract_version" in
	"tesseract 4."*) source_dir=/usr/share/tesseract-ocr/4.00/tessdata ;;
	"tesseract 5."*) source_dir="$fixed_dir" ;;
	*)
		printf 'Unsupported Tesseract version: %s\n' "$tesseract_version" >&2
		exit 1
		;;
esac
for lang in eng osd; do
	source_data="$source_dir/$lang.traineddata"
	fixed_data="$fixed_dir/$lang.traineddata"
	if [[ ! -s "$source_data" ]] || ! dpkg-query -S "$source_data" >/dev/null 2>&1; then
		printf 'Trained data is missing from the installed Tesseract package: %s\n' "$source_data" >&2
		exit 1
	fi
	if [[ "$source_data" != "$fixed_data" ]]; then
		install -D -o root -g root -m 0644 "$source_data" "$fixed_data"
	else
		chown root:root "$fixed_data"
		chmod 0644 "$fixed_data"
	fi
done

printf '\nPDF text tools:\n'
/usr/bin/pdftotext -v 2>&1 | head -n 1
/usr/bin/pdfinfo -v 2>&1 | head -n 1
/usr/bin/pdftoppm -v 2>&1 | head -n 1
printf '\nOCR tools:\n'
printf '%s\n' "$tesseract_version"
for lang in eng osd; do
	test -s "$fixed_dir/$lang.traineddata"
	test "$(stat -c '%U:%G:%a' "$fixed_dir/$lang.traineddata")" = "root:root:644"
done
printf 'English and orientation trained data: installed\n'
