package s3

import "testing"

func TestMediaContainerDetectionProfileIsFailClosed(t *testing.T) {
	t.Parallel()
	wav := append([]byte("RIFF\x24\x00\x00\x00WAVEfmt "), make([]byte, 28)...)
	if got := classifySample(wav, "audio/wav"); got != "audio/wav" {
		t.Fatalf("canonical WAV sample classified as %q", got)
	}
	mp4 := []byte("\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom")
	if got := classifySample(mp4, "audio/mp4"); got != "audio/mp4" {
		t.Fatalf("canonical MP4 container classified as %q", got)
	}
	oggAudio := append([]byte("OggS"), append(make([]byte, 20), []byte("OpusHead")...)...)
	if got := classifySample(oggAudio, "audio/ogg"); got != "audio/ogg" {
		t.Fatalf("canonical Ogg/Opus sample classified as %q", got)
	}
	oggUnknown := append([]byte("OggS"), make([]byte, 40)...)
	if got := classifySample(oggUnknown, "audio/ogg"); got != "" {
		t.Fatalf("unknown Ogg codec accepted as %q", got)
	}
	if got := classifySample([]byte("%PDF-1.7"), "audio/wav"); got != "" {
		t.Fatalf("document content crossed into media profile as %q", got)
	}
}
