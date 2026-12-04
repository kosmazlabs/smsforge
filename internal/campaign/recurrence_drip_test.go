package campaign

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

const (
	dripTemplateVersion1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"
	dripTemplateVersion2 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2"
)

func TestRecurringScheduleIsFiniteTimezoneAwareAndExclusive(t *testing.T) {
	t.Parallel()
	schedule := RecurringSchedule{
		Timezone:  "Europe/Istanbul",
		StartDate: "2026-08-24",
		LocalTime: "10:15",
		Rule: RecurrenceRule{
			Frequency: RecurrenceWeekly, Interval: 1,
			Weekdays:       []time.Weekday{time.Wednesday, time.Monday},
			MaxOccurrences: 4,
			Until:          time.Date(2026, 9, 30, 23, 59, 0, 0, time.UTC),
		},
	}
	first, err := schedule.Occurrences(time.Time{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []time.Time{
		time.Date(2026, 8, 24, 7, 15, 0, 0, time.UTC),
		time.Date(2026, 8, 26, 7, 15, 0, 0, time.UTC),
		time.Date(2026, 8, 31, 7, 15, 0, 0, time.UTC),
		time.Date(2026, 9, 2, 7, 15, 0, 0, time.UTC),
	}
	if !reflect.DeepEqual(first, want) {
		t.Fatalf("unexpected occurrences: %#v", first)
	}
	afterFirst, err := schedule.Occurrences(first[0], 10)
	if err != nil || !reflect.DeepEqual(afterFirst, want[1:]) {
		t.Fatalf("after is not exclusive: %#v %v", afterFirst, err)
	}
	canonical := schedule.Rule.CanonicalWeekdays()
	if !reflect.DeepEqual(canonical, []time.Weekday{time.Monday, time.Wednesday}) {
		t.Fatalf("weekdays are not canonical: %#v", canonical)
	}
	canonical[0] = time.Friday
	if schedule.Rule.Weekdays[0] != time.Wednesday {
		t.Fatal("canonical result aliased caller-owned input")
	}
}

func TestMonthlyRecurrenceSkipsMissingCalendarDays(t *testing.T) {
	t.Parallel()
	schedule := RecurringSchedule{
		Timezone: "UTC", StartDate: "2026-01-30", LocalTime: "12:00",
		Rule: RecurrenceRule{
			Frequency: RecurrenceMonthly, Interval: 1, MonthDays: []int{31},
			MaxOccurrences: 3, Until: time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC),
		},
	}
	got, err := schedule.Occurrences(time.Time{}, 10)
	want := []time.Time{
		time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC),
		time.Date(2026, 3, 31, 12, 0, 0, 0, time.UTC),
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected month-day materialization: %#v %v", got, err)
	}
}

func TestRecurrenceRejectsUnboundedAndDSTGapRules(t *testing.T) {
	t.Parallel()
	unbounded := RecurringSchedule{
		Timezone: "UTC", StartDate: "2026-01-01", LocalTime: "10:00",
		Rule: RecurrenceRule{Frequency: RecurrenceDaily, Interval: 1, MaxOccurrences: 10},
	}
	if _, err := unbounded.Occurrences(time.Time{}, 10); !errors.Is(err, ErrInvalidRecurrence) {
		t.Fatalf("unbounded recurrence accepted: %v", err)
	}
	dstGap := RecurringSchedule{
		Timezone: "America/New_York", StartDate: "2026-03-08", LocalTime: "02:30",
		Rule: RecurrenceRule{
			Frequency: RecurrenceDaily, Interval: 1, MaxOccurrences: 2,
			Until: time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC),
		},
	}
	if _, err := dstGap.Occurrences(time.Time{}, 10); !errors.Is(err, ErrInvalidRecurrence) {
		t.Fatalf("nonexistent local time accepted: %v", err)
	}
}

func TestDripPlanUsesLegalCalendarMinutesAndCopiesInput(t *testing.T) {
	t.Parallel()
	input := []DripStep{
		{Sequence: 2, Delay: 2 * time.Hour, TemplateVersionID: dripTemplateVersion2, Condition: DripCondition{Kind: DripDelivered}},
		{Sequence: 1, TemplateVersionID: dripTemplateVersion1, Condition: DripCondition{Kind: DripAlways}},
	}
	plan, err := NewDripPlan(input)
	if err != nil {
		t.Fatal(err)
	}
	input[0].TemplateVersionID = "mutated"
	if plan.Steps()[1].TemplateVersionID != dripTemplateVersion2 {
		t.Fatal("plan aliased caller input")
	}
	calendar := TenantCalendar{
		Timezone: "Europe/Istanbul", QuietStart: "21:00", QuietEnd: "09:00",
		Holidays: map[string]struct{}{},
	}
	start := time.Date(2026, 8, 23, 17, 59, 30, 0, time.UTC)
	first, err := plan.ScheduledAt(start, 1, calendar)
	if err != nil || !first.Equal(time.Date(2026, 8, 24, 6, 0, 0, 0, time.UTC)) {
		t.Fatalf("first step was not shifted to legal minute: %v %v", first, err)
	}
	second, err := plan.ScheduledAt(start, 2, calendar)
	if err != nil || !second.Equal(time.Date(2026, 8, 24, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("second step is not relative to legal first step: %v %v", second, err)
	}
}

func TestNextAllowedNeverRoundsBackward(t *testing.T) {
	t.Parallel()
	calendar := TenantCalendar{
		Timezone: "UTC", QuietStart: "21:00", QuietEnd: "09:00",
		Holidays: map[string]struct{}{},
	}
	from := time.Date(2026, 8, 24, 12, 0, 30, 0, time.UTC)
	got, err := calendar.NextAllowed(from)
	if err != nil || !got.Equal(time.Date(2026, 8, 24, 12, 1, 0, 0, time.UTC)) {
		t.Fatalf("next allowed rounded backward: %v %v", got, err)
	}
}

func TestNextAllowedJumpsWorstCaseHolidaysAndQuietHours(t *testing.T) {
	t.Parallel()
	startDay := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	holidays := make(map[string]struct{}, maxCalendarSearchDays-1)
	for offset := 0; offset < maxCalendarSearchDays-1; offset++ {
		holidays[startDay.AddDate(0, 0, offset).Format("2006-01-02")] = struct{}{}
	}
	calendar := TenantCalendar{
		Timezone: "UTC", QuietStart: "21:00", QuietEnd: "09:00", Holidays: holidays,
	}
	compiled, err := calendar.Compile()
	if err != nil {
		t.Fatal(err)
	}
	// The compiled calendar owns its holiday snapshot.
	delete(calendar.Holidays, startDay.Format("2006-01-02"))
	from := startDay.Add(22*time.Hour + 30*time.Second)
	got, jumps, err := compiled.nextAllowed(from)
	want := startDay.AddDate(0, 0, maxCalendarSearchDays-1).Add(9 * time.Hour)
	if err != nil || !got.Equal(want) {
		t.Fatalf("worst-case calendar jump failed: got=%v want=%v jumps=%d err=%v", got, want, jumps, err)
	}
	if jumps != maxCalendarSearchDays {
		t.Fatalf("calendar did not jump by date/interval: got %d jumps, want %d", jumps, maxCalendarSearchDays)
	}
}

func TestCalendarRejectsUnboundedHolidayInput(t *testing.T) {
	t.Parallel()
	holidays := make(map[string]struct{}, MaxTenantCalendarHolidays+1)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for offset := 0; offset <= MaxTenantCalendarHolidays; offset++ {
		holidays[start.AddDate(0, 0, offset).Format("2006-01-02")] = struct{}{}
	}
	calendar := TenantCalendar{
		Timezone: "UTC", QuietStart: "21:00", QuietEnd: "09:00", Holidays: holidays,
	}
	if _, err := calendar.Compile(); !errors.Is(err, ErrInvalidCalendar) {
		t.Fatalf("unbounded holiday input accepted: %v", err)
	}
}

func TestResolveLocalSelectsActualEarliestUTCForAmbiguousTransitions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		date     string
		clock    string
		timezone string
		want     time.Time
	}{
		{
			name: "new york one hour overlap", date: "2026-11-01", clock: "01:30",
			timezone: "America/New_York", want: time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC),
		},
		{
			name: "lord howe thirty minute overlap", date: "2026-04-05", clock: "01:30",
			timezone: "Australia/Lord_Howe", want: time.Date(2026, 4, 4, 14, 30, 0, 0, time.UTC),
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got, err := ResolveLocal(test.date, test.clock, test.timezone)
			if err != nil || !got.Equal(test.want) {
				t.Fatalf("unexpected earliest UTC: got=%v want=%v err=%v", got, test.want, err)
			}
		})
	}
}

func TestDripConditionsUseAuthoritativeTriState(t *testing.T) {
	t.Parallel()
	plan, err := NewDripPlan([]DripStep{
		{Sequence: 1, TemplateVersionID: dripTemplateVersion1, Condition: DripCondition{Kind: DripAlways}},
		{Sequence: 2, Delay: time.Hour, TemplateVersionID: dripTemplateVersion2, Condition: DripCondition{Kind: DripNotReplied}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if status, err := plan.Evaluate(2, RecipientSignals{}); err != nil || status != DripPending {
		t.Fatalf("open negative window was not pending: %v %v", status, err)
	}
	if status, err := plan.Evaluate(2, RecipientSignals{Replied: true}); err != nil || status != DripIneligible {
		t.Fatalf("observed reply did not immediately reject not_replied: %v %v", status, err)
	}
	if status, err := plan.Evaluate(2, RecipientSignals{ReplyWindowClosed: true}); err != nil || status != DripEligible {
		t.Fatalf("closed no-reply window was not eligible: %v %v", status, err)
	}
	if status, err := plan.Evaluate(2, RecipientSignals{ReplyWindowClosed: true, Replied: true}); err != nil || status != DripIneligible {
		t.Fatalf("reply did not authoritatively reject not_replied: %v %v", status, err)
	}
	positive := DripCondition{Kind: DripClicked}
	if status, err := positive.Evaluate(RecipientSignals{}); err != nil || status != DripPending {
		t.Fatalf("open positive window was not pending: %v %v", status, err)
	}
	if status, err := positive.Evaluate(RecipientSignals{ClickWindowClosed: true}); err != nil || status != DripIneligible {
		t.Fatalf("closed missing-click window was not ineligible: %v %v", status, err)
	}
	if status, err := positive.Evaluate(RecipientSignals{Clicked: true}); err != nil || status != DripEligible {
		t.Fatalf("authoritative click was not immediately eligible: %v %v", status, err)
	}
}

func TestDripConditionTriStateMatrix(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		condition DripConditionKind
		open      RecipientSignals
		closed    RecipientSignals
		observed  RecipientSignals
		negative  bool
	}{
		{
			name: "delivery", condition: DripDelivered,
			closed:   RecipientSignals{DeliveryTerminal: true},
			observed: RecipientSignals{Delivered: true},
		},
		{
			name: "click", condition: DripClicked,
			closed:   RecipientSignals{ClickWindowClosed: true},
			observed: RecipientSignals{Clicked: true},
		},
		{
			name: "reply", condition: DripReplied,
			closed:   RecipientSignals{ReplyWindowClosed: true},
			observed: RecipientSignals{Replied: true},
		},
		{
			name: "not delivery", condition: DripNotDelivered, negative: true,
			closed:   RecipientSignals{DeliveryTerminal: true},
			observed: RecipientSignals{Delivered: true},
		},
		{
			name: "not click", condition: DripNotClicked, negative: true,
			closed:   RecipientSignals{ClickWindowClosed: true},
			observed: RecipientSignals{Clicked: true},
		},
		{
			name: "not reply", condition: DripNotReplied, negative: true,
			closed:   RecipientSignals{ReplyWindowClosed: true},
			observed: RecipientSignals{Replied: true},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			condition := DripCondition{Kind: test.condition}
			if status, err := condition.Evaluate(test.open); err != nil || status != DripPending {
				t.Fatalf("open window: status=%v err=%v", status, err)
			}
			closedWant := DripIneligible
			if test.negative {
				closedWant = DripEligible
			}
			if status, err := condition.Evaluate(test.closed); err != nil || status != closedWant {
				t.Fatalf("closed window: status=%v want=%v err=%v", status, closedWant, err)
			}
			observedWant := DripEligible
			if test.negative {
				observedWant = DripIneligible
			}
			if status, err := condition.Evaluate(test.observed); err != nil || status != observedWant {
				t.Fatalf("observed event: status=%v want=%v err=%v", status, observedWant, err)
			}
		})
	}
}

func TestDripPlanRejectsGapsAndImmediateFollowups(t *testing.T) {
	t.Parallel()
	for _, steps := range [][]DripStep{
		{{Sequence: 2, TemplateVersionID: dripTemplateVersion2, Condition: DripCondition{Kind: DripAlways}}},
		{
			{Sequence: 1, TemplateVersionID: dripTemplateVersion1, Condition: DripCondition{Kind: DripAlways}},
			{Sequence: 2, TemplateVersionID: dripTemplateVersion2, Condition: DripCondition{Kind: DripAlways}},
		},
		{{Sequence: 1, TemplateVersionID: dripTemplateVersion1, Condition: DripCondition{Kind: DripDelivered}}},
		{{Sequence: 1, TemplateVersionID: "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAA1", Condition: DripCondition{Kind: DripAlways}}},
		{{Sequence: 1, TemplateVersionID: "00000000-0000-0000-0000-000000000000", Condition: DripCondition{Kind: DripAlways}}},
	} {
		if _, err := NewDripPlan(steps); !errors.Is(err, ErrInvalidDripPlan) {
			t.Fatalf("unsafe plan accepted: %#v %v", steps, err)
		}
	}
}
