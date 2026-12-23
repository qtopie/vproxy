//go:build linux && !android

package internal

import (
	"github.com/qtopie/vproxy/proxy/ebpf"
	"github.com/qtopie/vproxy/proxy/tproxy"
)

func init() {
	ebpf.ProcessMetadataRecorder = tproxy.RecordProcessMetadata
}
