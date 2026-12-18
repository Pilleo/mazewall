package schema

import "testing"

func TestCanonicalStackIDDeterminismAndValidation(t *testing.T) {
	scopeA := JVMScope{
		Label:      "temurin-25.0.4.1+1-lts-linux-amd64",
		JVMBuildID: "e4dad22744e32e4d71755f4a58c5cf1f1d336f87",
		JVMSHA256:  "5e0fb6e83a5676090f28ff0b453e9199df06af1ff90d473c1b9837e41096114c",
	}
	scopeB := JVMScope{
		Label:      "ubuntu-25.0.5.1-linux-amd64",
		JVMBuildID: "71dde59766c7a931d4303fca4c7956dae3d10d3f",
		JVMSHA256:  "de8dc22f3075036102e331d3b44125fe294a886dec965cadc1a7ca17cd080f33",
	}
	f1 := StackFrame{FrameType: "hotspot", FunctionName: "com.acme.App.main"}
	f2 := StackFrame{FrameType: "hotspot", FunctionName: "com.acme.Service.run"}

	if _, err := CanonicalStackID(scopeA, nil); err == nil {
		t.Fatal("expected empty frames to return an error")
	}
	if _, err := CanonicalStackID(scopeA, []StackFrame{f1, {FrameType: "error", ErrorFrame: true}}); err == nil {
		t.Fatal("expected ErrorFrame=true to return an error")
	}

	id1, err := CanonicalStackID(scopeA, []StackFrame{f1, f2})
	if err != nil {
		t.Fatalf("CanonicalStackID failed: %v", err)
	}
	id2, err := CanonicalStackID(scopeA, []StackFrame{f1, f2})
	if err != nil {
		t.Fatalf("CanonicalStackID second call failed: %v", err)
	}
	if len(id1) != 64 || id1 != id2 {
		t.Fatalf("expected deterministic 64-hex digest, got %q / %q", id1, id2)
	}

	reordered, err := CanonicalStackID(scopeA, []StackFrame{f2, f1})
	if err != nil {
		t.Fatal(err)
	}
	if reordered == id1 {
		t.Fatal("frame order change must produce distinct stack ID")
	}

	otherScope, err := CanonicalStackID(scopeB, []StackFrame{f1, f2})
	if err != nil {
		t.Fatal(err)
	}
	if otherScope == id1 {
		t.Fatal("JVMScope change must produce distinct stack ID")
	}
}
