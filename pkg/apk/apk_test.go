package apk

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_getApkPackages(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "APKINDEX.tar.gz"))
	assert.NoError(t, err)

	// create a test server for melange bump to fetch the tarball and generate SHA
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		// Test request parameters
		assert.Equal(t, req.URL.String(), "/APKINDEX.tar.gz")

		// Send response to be tested
		_, err = rw.Write(data)
		assert.NoError(t, err)
	}))

	c := New(server.Client(), server.URL+"/APKINDEX.tar.gz")
	wolfiPackages, err := c.GetApkPackages()
	assert.NoError(t, err)
	assert.Equal(t, "x86_64", wolfiPackages["pkgconf-doc"].Arch)
	assert.Equal(t, "5.2_rc4-r0", wolfiPackages["bash-doc"].Version)
}

func Test_ParseApkIndex(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "APKINDEX"))
	assert.NoError(t, err)

	wolfiPackages, err := ParseUnpackedApkIndex(f)
	assert.NoError(t, err)
	assert.Equal(t, "4.33-r0", wolfiPackages["libev-doc"].Version)
	assert.Equal(t, "0.19.0-r13", wolfiPackages["tini"].Version)
}

func Test_ParseApkIndex_PostRelease(t *testing.T) {
	// APK "_p<N>" patchlevels are newer than the base version they follow.
	index := `P:sudo
V:1.9.17-r3
A:x86_64
o:sudo

P:sudo
V:1.9.17_p2-r0
A:x86_64
o:sudo

P:sudo
V:1.9.17-r2
A:x86_64
o:sudo
`
	wolfiPackages, err := ParseUnpackedApkIndex(io.NopCloser(strings.NewReader(index)))
	assert.NoError(t, err)
	assert.Equal(t, "1.9.17_p2-r0", wolfiPackages["sudo"].Version)
}
