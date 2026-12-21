package mesh

import (
	"net/netip"
	"testing"
	"time"
)

func pfx(s string) netip.Prefix {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		panic(err)
	}
	return p
}

func adv(prefix, source string, seqno uint16, metric uint32) Advertisement {
	return Advertisement{Prefix: pfx(prefix), SourceID: source, Seqno: seqno, Metric: metric}
}

func TestEWMA(t *testing.T) {
	e := NewEWMA(0.5)
	if _, ok := e.Value(); ok {
		t.Fatal("Value before any sample must report unset")
	}
	e.Add(100)
	if v, _ := e.Value(); v != 100 {
		t.Fatalf("first sample = %v, want 100", v)
	}
	e.Add(200)
	if v, _ := e.Value(); v != 150 {
		t.Fatalf("ewma = %v, want 150", v)
	}
	e.Add(200)
	if v, _ := e.Value(); v != 175 {
		t.Fatalf("ewma = %v, want 175", v)
	}
}

func TestEWMAAlphaClamp(t *testing.T) {
	for _, alpha := range []float64{0, -1, 2} {
		e := NewEWMA(alpha)
		e.Add(10)
		e.Add(20)
		if _, ok := e.Value(); !ok {
			t.Fatalf("alpha %v: no value", alpha)
		}
	}
}

func TestTableAcceptNewRoute(t *testing.T) {
	tab := NewRouteTable(time.Minute)
	if !tab.Update("n1", adv("10.1.0.0/24", "srcB", 1, 0), 11000) {
		t.Fatal("new route not accepted")
	}
	sel := tab.Selected()
	if len(sel) != 1 || sel[0].NextHop != "n1" || sel[0].Metric != 11000 {
		t.Fatalf("selected = %+v", sel)
	}
}

func TestTableFeasibility(t *testing.T) {
	newTable := func() *RouteTable {
		tab := NewRouteTable(time.Minute)
		tab.Update("n1", adv("10.1.0.0/24", "srcB", 10, 0), 20000)
		return tab
	}

	t.Run("reject older seqno", func(t *testing.T) {
		tab := newTable()
		if tab.Update("n1", adv("10.1.0.0/24", "srcB", 9, 0), 10000) {
			t.Fatal("older seqno accepted")
		}
	})

	t.Run("accept newer seqno with worse metric", func(t *testing.T) {
		tab := newTable()
		if !tab.Update("n1", adv("10.1.0.0/24", "srcB", 11, 0), 50000) {
			t.Fatal("newer seqno rejected")
		}
		if sel := tab.Selected(); sel[0].Metric != 50000 {
			t.Fatalf("metric = %d, want 50000", sel[0].Metric)
		}
	})

	t.Run("equal seqno accepts better metric only", func(t *testing.T) {
		tab := newTable()
		if !tab.Update("n1", adv("10.1.0.0/24", "srcB", 10, 0), 15000) {
			t.Fatal("better metric with equal seqno rejected")
		}
		if tab.Update("n1", adv("10.1.0.0/24", "srcB", 10, 0), 25000) {
			t.Fatal("worse metric with equal seqno accepted")
		}
	})

	t.Run("retraction always accepted", func(t *testing.T) {
		tab := newTable()
		if !tab.Update("n1", adv("10.1.0.0/24", "srcB", 9, InfiniteMetric), 15000) {
			t.Fatal("retraction rejected")
		}
		if sel := tab.Selected(); len(sel) != 0 {
			t.Fatalf("retracted route still selected: %+v", sel)
		}
	})
}

func TestTableSelectsBestVia(t *testing.T) {
	tab := NewRouteTable(time.Minute)
	tab.Update("n1", adv("10.1.0.0/24", "srcB", 1, 0), 30000)
	tab.Update("n2", adv("10.1.0.0/24", "srcB", 1, 0), 20000)
	sel := tab.Selected()
	if len(sel) != 1 || sel[0].NextHop != "n2" {
		t.Fatalf("selected = %+v, want via n2", sel)
	}

	// Link n2 goes down: the table must fall back to n1.
	tab.RemoveLink("n2")
	sel = tab.Selected()
	if len(sel) != 1 || sel[0].NextHop != "n1" {
		t.Fatalf("after RemoveLink selected = %+v, want via n1", sel)
	}
}

func TestTableTieBreakDeterministic(t *testing.T) {
	tab := NewRouteTable(time.Minute)
	tab.Update("z9", adv("10.1.0.0/24", "srcB", 1, 0), 20000)
	tab.Update("a1", adv("10.1.0.0/24", "srcB", 1, 0), 20000)
	if sel := tab.Selected(); sel[0].NextHop != "a1" {
		t.Fatalf("tie-break picked %q, want a1 (lexicographic)", sel[0].NextHop)
	}
}

func TestTableExpiry(t *testing.T) {
	now := time.Now()
	clock := &now
	tab := NewRouteTable(time.Minute).withClock(func() time.Time { return *clock })
	tab.Update("n1", adv("10.1.0.0/24", "srcB", 1, 0), 20000)
	if tab.Expire() {
		t.Fatal("fresh entry expired")
	}
	now = now.Add(2 * time.Minute)
	if !tab.Expire() {
		t.Fatal("stale entry not expired")
	}
	if tab.Len() != 0 {
		t.Fatalf("Len = %d after expiry, want 0", tab.Len())
	}
}

func TestTableRefreshExtendsExpiry(t *testing.T) {
	now := time.Now()
	clock := &now
	tab := NewRouteTable(time.Minute).withClock(func() time.Time { return *clock })
	a := adv("10.1.0.0/24", "srcB", 1, 0)
	tab.Update("n1", a, 20000)
	now = now.Add(50 * time.Second)
	if tab.Update("n1", a, 20000) {
		t.Fatal("identical refresh reported a change")
	}
	now = now.Add(50 * time.Second) // 100 s > ttl since first update, but refreshed at 50 s
	if tab.Expire() {
		t.Fatal("refreshed entry expired")
	}
}

func TestTableMetricSaturation(t *testing.T) {
	tab := NewRouteTable(time.Minute)
	tab.Update("n1", adv("10.1.0.0/24", "srcB", 1, InfiniteMetric-100), 20000)
	if sel := tab.Selected(); len(sel) != 0 {
		t.Fatalf("saturated INF metric selected: %+v", sel)
	}
}

func TestTableMultiPrefixIndependent(t *testing.T) {
	tab := NewRouteTable(time.Minute)
	tab.Update("n1", adv("10.1.0.0/24", "srcB", 1, 0), 20000)
	tab.Update("n1", adv("10.2.0.0/24", "srcC", 1, 0), 30000)
	if sel := tab.Selected(); len(sel) != 2 {
		t.Fatalf("selected = %+v, want 2 routes", sel)
	}
}
