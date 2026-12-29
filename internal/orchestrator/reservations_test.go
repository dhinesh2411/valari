package orchestrator

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/model"
)

func TestAffordableBudgetAccounting(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	started := now.Add(-90 * time.Second)
	task := &model.Task{
		BudgetTokens: 100, BudgetTurns: 10,
		TokensUsed: 40, TurnsUsed: 4,
	}
	if !affordableBudget(task, 60, 6, budgetReservation{}, now) {
		t.Fatal("exact remaining tokens/turns should be affordable")
	}
	if affordableBudget(task, 61, 1, budgetReservation{}, now) {
		t.Fatal("over-budget tokens accepted")
	}
	if affordableBudget(task, 1, 7, budgetReservation{}, now) {
		t.Fatal("over-budget turns accepted")
	}
	if affordableBudget(task, 11, 2, budgetReservation{Tokens: 50, Turns: 1}, now) {
		t.Fatal("in-flight reservation not counted")
	}
	if !affordableBudget(task, 10, 2, budgetReservation{Tokens: 49, Turns: 1}, now) {
		t.Fatal("reservation within headroom rejected")
	}
	if affordableBudget(nil, 1, 1, budgetReservation{}, now) {
		t.Fatal("nil task considered affordable")
	}

	// Zero token/turn budgets mean "unlimited" for those dimensions.
	unlimited := &model.Task{}
	if !affordableBudget(unlimited, 999999, 999, budgetReservation{}, now) {
		t.Fatal("unlimited task rejected")
	}

	// USD budget exhausted or seconds budget exceeded is unaffordable.
	usd := &model.Task{BudgetUSD: 5, CostUSD: 5}
	if affordableBudget(usd, 1, 1, budgetReservation{}, now) {
		t.Fatal("exhausted USD budget considered affordable")
	}
	usd.CostUSD = 4.99
	if !affordableBudget(usd, 1, 1, budgetReservation{}, now) {
		t.Fatal("USD headroom rejected")
	}
	timed := &model.Task{BudgetSeconds: 60, StartedAt: &started}
	if affordableBudget(timed, 1, 1, budgetReservation{}, now) {
		t.Fatal("expired seconds budget considered affordable")
	}
	fresh := now.Add(-10 * time.Second)
	timed2 := &model.Task{BudgetSeconds: 60, StartedAt: &fresh}
	if !affordableBudget(timed2, 1, 1, budgetReservation{}, now) {
		t.Fatal("seconds budget with headroom rejected")
	}
}

func TestReserveForTaskParallelReservations(t *testing.T) {
	m := &Manager{}
	taskID := uuid.New()
	task := &model.Task{BudgetTokens: 100, BudgetTurns: 100}

	// 10 workers each need 21 tokens: only 4 can be in flight at once
	// (4*21=84 <= 100; the fifth would be 105 > 100). Previously all 10 could
	// pass the same affordability check before any usage was recorded.
	const workers = 10
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		release []func()
		denied  atomic.Int32
	)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rel, ok := m.reserveForTask(taskID, task, 21, 1)
			if !ok {
				denied.Add(1)
				return
			}
			mu.Lock()
			release = append(release, rel)
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()

	if len(release) != 4 || denied.Load() != int32(workers-4) {
		t.Fatalf("parallel reservations: accepted=%d denied=%d, want 4/6", len(release), denied.Load())
	}
	m.reserveMu.Lock()
	res := m.reserved[taskID]
	m.reserveMu.Unlock()
	if res.Tokens != 84 || res.Turns != 4 {
		t.Fatalf("booked reservation = %+v, want tokens=84 turns=4", res)
	}

	// Releasing one worker frees room for exactly one more reservation.
	release[0]()
	release[0]() // idempotent: must not double-credit
	rel, ok := m.reserveForTask(taskID, task, 21, 1)
	if !ok {
		t.Fatal("reservation after release was denied")
	}
	if _, ok := m.reserveForTask(taskID, task, 21, 1); ok {
		t.Fatal("over-reservation accepted after refill")
	}
	// Release everything, including the refill, and verify the map is empty.
	for _, r := range release[1:] {
		r()
	}
	rel()
	m.reserveMu.Lock()
	remaining, exists := m.reserved[taskID]
	m.reserveMu.Unlock()
	if exists || remaining != (budgetReservation{}) {
		t.Fatalf("reservations not cleared: exists=%v value=%+v", exists, remaining)
	}

	// Turn reservation blocks independently even when tokens are plentiful.
	turnID := uuid.New()
	turnTask := &model.Task{BudgetTokens: 1000000, BudgetTurns: 3}
	rel1, ok := m.reserveForTask(turnID, turnTask, 1, 2)
	if !ok {
		t.Fatal("first turn reservation denied")
	}
	if _, ok := m.reserveForTask(turnID, turnTask, 1, 2); ok {
		t.Fatal("turn over-reservation accepted")
	}
	if _, ok := m.reserveForTask(turnID, &model.Task{BudgetTokens: 1, BudgetTurns: 10}, 999, 1); ok {
		t.Fatal("token over-reservation accepted on same task id")
	}
	rel1()
}
