package otelwire

import _ "embed"

//go:embed jvm_enricher_bpfel.o
var bpfObjectBytes []byte
