package eval

import (
	"math"
	"testing"

	"github.com/vijay-fourcore/cti-extractor/pkg/graph"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestSetF1(t *testing.T) {
	// pred {a,b,c} vs exp {b,c,d}: tp=2 -> P=2/3, R=2/3, F1=2/3
	got := SetF1([]string{"a", "B", "c"}, []string{"b", "c", "d"})
	if !near(got.Precision, 2.0/3) || !near(got.Recall, 2.0/3) || !near(got.F1, 2.0/3) {
		t.Fatalf("F1 = %+v", got)
	}
	if e := SetF1(nil, []string{"x"}); e.Recall != 0 || e.F1 != 0 {
		t.Fatalf("empty prediction should score 0: %+v", e)
	}
}

func TestAttributeMetrics(t *testing.T) {
	pairs := []LabelPair{
		{"C2", "C2"},           // correct, class C2
		{"C2", "hosting"},      // wrong, truth hosting
		{"hosting", "hosting"}, // correct, class hosting
		{"None", "C2"},         // excess abstention
	}
	if a := Accuracy(pairs); !near(a, 0.5) {
		t.Fatalf("accuracy = %v, want 0.5", a)
	}
	// balanced acc: recall C2 = 1/2, hosting = 1/2, None(truth) absent -> mean over {C2,hosting}=0.5
	if b := BalancedAccuracy(pairs); !near(b, 0.5) {
		t.Fatalf("balanced = %v, want 0.5", b)
	}
	// FDR: truth!=None count=4, predicted None among them=1 -> 0.25
	if f := FDR(pairs); !near(f, 0.25) {
		t.Fatalf("FDR = %v, want 0.25", f)
	}
	// FNR: no truly-None instances -> 0
	if f := FNR(pairs); !near(f, 0) {
		t.Fatalf("FNR = %v, want 0", f)
	}
}

func TestFNRSpeculation(t *testing.T) {
	pairs := []LabelPair{
		{"C2", "None"},   // speculation
		{"None", "None"}, // correct abstain
	}
	if f := FNR(pairs); !near(f, 0.5) {
		t.Fatalf("FNR = %v, want 0.5", f)
	}
}

func TestGraphMetrics(t *testing.T) {
	g := graph.Graph{
		Nodes: []graph.Node{
			{ID: "p1", Type: graph.TypePlaybook},
			{ID: "s1", Type: graph.TypeStep},
			{ID: "s2", Type: graph.TypeStep}, // orphan: no HAS_STEP
			{ID: "i1", Type: graph.TypeInfrastructure},
			{ID: "h1", Type: graph.TypeHash},
		},
		Edges: []graph.Edge{
			{From: "p1", To: "s1", Rel: graph.RelHasStep},
			{From: "s1", To: "i1", Rel: graph.RelInvolves},
		},
	}
	if si := StructuralIntegrity(g); !near(si, 0.5) { // 1 of 2 steps attached
		t.Fatalf("structural integrity = %v, want 0.5", si)
	}
	if d := IOCIntegrationDensity(g); !near(d, 0.5) { // 1 INVOLVES / 2 IOC nodes
		t.Fatalf("ioc density = %v, want 0.5", d)
	}
}
