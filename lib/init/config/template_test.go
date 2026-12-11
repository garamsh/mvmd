package config

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func guestOf(initrd string) func() ([]byte, error) {
	return func() ([]byte, error) {
		return json.Marshal(map[string]any{
			"kernels":        map[string]any{"naru": map[string]string{"path": "/k", "sha256": "kk"}},
			"default_kernel": "naru",
			"guest_initrd":   map[string]string{"path": "/g", "sha256": initrd},
		})
	}
}

const mvmdLike = `{"initrd_sha256": {{json .guest_initrd.sha256}}, "kernels": {{json .kernels}}, "kernel": {{json (index .kernels .default_kernel).path}}}`

func TestRender_TakesTheDigestsFromTheGuestManifestOfTheBootedImage(t *testing.T) {
	f := File{Path: "/run/x/c.json", Content: mvmdLike, Template: TemplateGuest}
	old, err := f.Render(guestOf("old"))
	require.NoError(t, err)
	now, err := f.Render(guestOf("new"))
	require.NoError(t, err)
	require.JSONEq(t, `{"initrd_sha256":"old","kernels":{"naru":{"path":"/k","sha256":"kk"}},"kernel":"/k"}`, string(old))
	require.JSONEq(t, `{"initrd_sha256":"new","kernels":{"naru":{"path":"/k","sha256":"kk"}},"kernel":"/k"}`, string(now))
}

func TestRender_ControlAFileWithNoTemplateIsWrittenAsItStandsAndNeverReadsTheManifest(t *testing.T) {
	f := File{Path: "/run/x/c.json", Content: mvmdLike}
	got, err := f.Render(func() ([]byte, error) { return nil, errors.New("read") })
	require.NoError(t, err)
	require.Equal(t, mvmdLike, string(got))
}

func TestRender_RefusesWhatItCannotRenderAndWritesNothing(t *testing.T) {
	missing := File{Path: "/p", Content: `{{json .nope}}`, Template: TemplateGuest}
	_, err := missing.Render(guestOf("a"))
	require.ErrorContains(t, err, "nope")
	_, err = File{Path: "/p", Content: "x", Template: TemplateGuest}.Render(func() ([]byte, error) { return nil, errors.New("no file") })
	require.ErrorContains(t, err, "no file")
	_, err = File{Path: "/p", Content: "x", Template: TemplateGuest}.Render(func() ([]byte, error) { return []byte("{"), nil })
	require.ErrorContains(t, err, "not JSON")
}

func TestCheckTemplate_RefusesAnotherNameAndContentThatDoesNotParse(t *testing.T) {
	require.NoError(t, File{Content: "{{", Template: ""}.checkTemplate())
	require.NoError(t, File{Content: mvmdLike, Template: TemplateGuest}.checkTemplate())
	require.ErrorContains(t, File{Content: "x", Template: "host"}.checkTemplate(), `must be "guest"`)
	require.ErrorContains(t, File{Content: "{{", Template: TemplateGuest}.checkTemplate(), "not a template")
}

// literalPins is a file as one stored before naru ADR 0106 holds it: the guest paths and the digests of the
// image it was made for, in each of the two forms a digest is pinned.
func literalPins(kernel, initrd string) string {
	return `{"kernels":{"naru":{"path":"/usr/lib/naru/guest/k","sha256":"` + kernel + `"}},` +
		`"initrd":"/usr/lib/naru/guest/g","initrd_sha256":"` + initrd + `",` +
		`"binary":"/bin/vmm","binary_sha256":"vmm","bytes":9007199254740993}`
}

func manifestOf(kernel, initrd string) func() ([]byte, error) {
	return func() ([]byte, error) {
		return []byte(`{"kernels":{"naru":{"path":"/usr/lib/naru/guest/k","sha256":"` + kernel + `"}},` +
			`"guest_initrd":{"path":"/usr/lib/naru/guest/g","sha256":"` + initrd + `"}}`), nil
	}
}

func TestRender_ReplacesTheDigestsAStoredFilePinsOnTheGuestFilesWithTheBootedImages(t *testing.T) {
	f := File{Path: "/run/x/c.json", Content: literalPins("k-old", "g-old")}

	got, err := f.Render(manifestOf("k-new", "g-new"))

	require.NoError(t, err)
	require.JSONEq(t, literalPins("k-new", "g-new"), string(got))
	require.Contains(t, string(got), "9007199254740993", "a number is written as it was")
}

func TestRender_ControlAFileThatPinsTheBootedImagesDigestsOrIsNotJSONIsWrittenByteForByte(t *testing.T) {
	for name, content := range map[string]string{
		"the booted image's digests": literalPins("k", "g"),
		"not JSON":                   "kernel: /usr/lib/naru/guest/k\n",
		"two JSON values":            literalPins("old", "old") + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := File{Path: "/run/x/c", Content: content}.Render(manifestOf("k", "g"))

			require.NoError(t, err)
			require.Equal(t, content, string(got))
		})
	}
}

func TestRender_RefusesAFileThatNamesAGuestFileWhenTheManifestCannotBeRead(t *testing.T) {
	_, err := File{Path: "/p", Content: literalPins("k", "g")}.Render(func() ([]byte, error) { return nil, errors.New("no file") })

	require.ErrorContains(t, err, "/p: pin the guest files: no file")
}
