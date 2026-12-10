package ui

import (
	"encoding/base64"
	"fmt"
	"html/template"

	"rsc.io/qr"
)

// qrScale is the size of one module of a QR code in pixels of the
// image.
const qrScale = 4

// maxQRText bounds the text of a QR code: the address of an
// authenticator secret is far shorter.
const maxQRText = 512

// qrQuiet is the white margin a scanner needs around a code, in modules
// on every side; the image of rsc.io/qr has it.
const qrQuiet = 4

// QR draws text as a QR code and returns the image as a data: address
// for an img element, with the side of the image in pixels. The image is
// part of the page: no address serves it, and the
// Content-Security-Policy of the pages allows data: images only.
func QR(text string) (image template.URL, side int, err error) {
	if text == "" || len(text) > maxQRText {
		return "", 0, fmt.Errorf("qr code: text of %d bytes", len(text))
	}
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", 0, fmt.Errorf("qr code: %w", err)
	}
	code.Scale = qrScale
	//nolint:gosec // G203: the address is built here from an image, never from input
	image = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()))
	return image, (code.Size + 2*qrQuiet) * qrScale, nil
}
