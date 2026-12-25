package igrunner

import "testing"

func TestClassifyFrameType(t *testing.T) {
	tests := []struct {
		sym  string
		want string
	}{
		{"void com.example.App.main(java.lang.String[])", "hotspot"},
		{"int java.io.UnixFileSystem.open0(java.lang.String)", "hotspot"},
		{"void com.example.App$$Lambda/0x1234.run()", "hotspot"},
		{"__GI___open64", "native"},
		{"Java_java_io_FileInputStream_open0", "native"},
		{"JVM_Open", "native"},
		{"os::open", "native"},
		{"Interpreter", "native"},
		{"syscall", "native"},
		{"libnio.so+0xe98b", "native"},
		{"open64@@GLIBC_2.34", "native"},
		{"inflate.part.0", "native"},
		{"_IO_fopen.cold", "native"},
		{"foo.isra.0", "native"},
		{"bar.constprop.0", "native"},
		{"0x7fba7f082802", "native"},
	}
	for _, tc := range tests {
		if got := ClassifyFrameType(tc.sym); got != tc.want {
			t.Errorf("ClassifyFrameType(%q) = %q, want %q", tc.sym, got, tc.want)
		}
	}
}

func TestSplitAndNormalizeFrames(t *testing.T) {
	raw := SplitUstackString("void App.leaf();[unknown];void App.main(java.lang.String[]);__open64")
	frames := NormalizeFrames(raw)
	if len(frames) != 3 {
		t.Fatalf("expected 3 frames, got %d: %+v", len(frames), frames)
	}
	if !HasJavaFrame(frames) {
		t.Fatal("expected HasJavaFrame=true")
	}
	if frames[0].FrameType != "hotspot" || frames[2].FrameType != "native" {
		t.Fatalf("unexpected frame types: %+v", frames)
	}
}
