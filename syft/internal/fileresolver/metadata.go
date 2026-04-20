package fileresolver

import (
	"os"

	"github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/syft/internal/windows"
)

func NewMetadataFromPath(path string, info os.FileInfo) file.Metadata {
	return newMetadataFromPath(path, info, false)
}

func NewMetadataFromPathSkipMIME(path string, info os.FileInfo) file.Metadata {
	return newMetadataFromPath(path, info, true)
}

func newMetadataFromPath(path string, info os.FileInfo, skipMIME bool) file.Metadata {
	var mimeType string
	uid, gid := getXid(info)

	ty := file.TypeFromMode(info.Mode())

	if !skipMIME && ty == file.TypeRegular {
		usablePath := path
		if windows.HostRunningOnWindows() {
			usablePath = windows.FromPosix(usablePath)
		}

		f, err := os.Open(usablePath)
		if err != nil {
			f = nil
		} else {
			defer internal.CloseAndLogError(f, usablePath)
		}

		mimeType = file.MIMEType(f)
	}

	return file.Metadata{
		FileInfo: info,
		Path:     path,
		Type:     ty,
		UserID:   uid,
		GroupID:  gid,
		MIMEType: mimeType,
	}
}
