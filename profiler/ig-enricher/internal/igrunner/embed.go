package igrunner

import _ "embed"

// EmbeddedGadgetOCITar holds the reproducibly built OCI layout archive for
// mw-jvm-syscalls, generated during `make gadget` into internal/igrunner/embed/.
//
//go:embed embed/gadget.oci.tar
var EmbeddedGadgetOCITar []byte
