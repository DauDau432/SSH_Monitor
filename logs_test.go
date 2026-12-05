package main

import (
	"fmt"
	"testing"
)

func TestLogBuffer(t *testing.T) {
	b := &logBuffer{}
	for i := 1; i <= 3*logBufferMax; i++ {
		fmt.Fprintf(b, "dòng %d\n", i)
	}
	all := b.since(0)
	if len(all) != logBufferMax || all[0].Text != fmt.Sprintf("dòng %d", 2*logBufferMax+1) {
		t.Fatalf("since(0): len=%d first=%+v", len(all), all[0])
	}
	last := all[len(all)-1].Seq
	if got := b.since(last); len(got) != 0 {
		t.Fatalf("không có dòng mới mà vẫn trả %d dòng", len(got))
	}
	fmt.Fprint(b, "mới\n")
	if got := b.since(last); len(got) != 1 || got[0].Text != "mới" || got[0].Seq != last+1 {
		t.Fatalf("since(last) = %+v", got)
	}
}
