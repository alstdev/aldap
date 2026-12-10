package ui

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"strings"
	"testing"

	"rsc.io/qr"
)

// TestQR_Image: the address holds a PNG image of the code of the text,
// with the quiet zone a scanner needs, and nothing else.
func TestQR_Image(t *testing.T) {
	t.Parallel()
	const text = "otpauth://totp/Example%20Org:j.smith?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example%20Org"
	got, size, err := QR(text)
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(string(got), prefix) {
		t.Fatalf("address %.40q", got)
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(string(got), prefix))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	want, err := qr.Encode(text, qr.M)
	if err != nil {
		t.Fatal(err)
	}
	// Four modules of white around the code on every side.
	side := (want.Size + 8) * qrScale
	if b := img.Bounds(); b.Dx() != side || b.Dy() != side || size != side {
		t.Fatalf("image %dx%d, want %dx%d", b.Dx(), b.Dy(), side, side)
	}
	for y := range want.Size {
		for x := range want.Size {
			r, _, _, _ := img.At((x+4)*qrScale+1, (y+4)*qrScale+1).RGBA()
			if black := r == 0; black != want.Black(x, y) {
				t.Fatalf("module %d,%d: black %v, want %v", x, y, black, want.Black(x, y))
			}
		}
	}
	if r, _, _, _ := img.At(1, 1).RGBA(); r == 0 {
		t.Error("no quiet zone")
	}
}

// TestQR_Refused: an empty or an overlong text gives no image.
func TestQR_Refused(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"", strings.Repeat("x", maxQRText+1), strings.Repeat("x", maxQRText)} {
		if got, _, err := QR(text); (err == nil) != (len(text) == maxQRText) || (err != nil && got != "") {
			t.Errorf("text of %d bytes: %v", len(text), err)
		}
	}
}
