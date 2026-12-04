package campaign

import (
	"errors"
	"sort"
	"time"
)

var ErrInvalidRecurrence = errors.New("campaign: invalid recurrence")

const (
	MaxRecurrenceOccurrences = 1000
	MaxRecurrencePage        = 100
	maxRecurrenceYears       = 10
)

type RecurrenceFrequency string

const (
	RecurrenceDaily   RecurrenceFrequency = "daily"
	RecurrenceWeekly  RecurrenceFrequency = "weekly"
	RecurrenceMonthly RecurrenceFrequency = "monthly"
)

// RecurrenceRule is deliberately finite. Both an occurrence cap and a UTC
// cutoff are required so a malformed or abandoned schedule cannot create an
// unbounded queue.
type RecurrenceRule struct {
	Frequency      RecurrenceFrequency
	Interval       int
	Weekdays       []time.Weekday
	MonthDays      []int
	MaxOccurrences int
	Until          time.Time
}

// RecurringSchedule stores the user's wall-clock intent separately from UTC.
// This prevents daylight-saving or host-timezone changes from silently
// rewriting a schedule.
type RecurringSchedule struct {
	Timezone  string
	StartDate string
	LocalTime string
	Rule      RecurrenceRule
}

// Occurrences returns UTC instants strictly after after. A zero after value
// starts at the schedule anchor. Nonexistent DST wall times fail closed instead
// of being shifted by the runtime.
func (schedule RecurringSchedule) Occurrences(after time.Time, limit int) ([]time.Time, error) {
	startDay, startInstant, weekdays, monthDays, err := schedule.validated()
	if err != nil || limit < 1 || limit > MaxRecurrencePage {
		return nil, ErrInvalidRecurrence
	}
	if !after.IsZero() {
		after = after.UTC()
	}
	until := schedule.Rule.Until.UTC()
	location, _ := time.LoadLocation(schedule.Timezone)
	untilLocal := until.In(location)
	untilDay := time.Date(untilLocal.Year(), untilLocal.Month(), untilLocal.Day(), 0, 0, 0, 0, time.UTC)
	result := make([]time.Time, 0, limit)
	ordinal := 0
	for offset := 0; ; offset++ {
		day := startDay.AddDate(0, 0, offset)
		if day.After(untilDay) {
			break
		}
		if day.After(startDay.AddDate(maxRecurrenceYears, 0, 1)) {
			return nil, ErrInvalidRecurrence
		}
		if !recurrenceDayMatches(startDay, day, schedule.Rule, weekdays, monthDays) {
			continue
		}
		candidate, resolveErr := ResolveLocal(
			day.Format("2006-01-02"), schedule.LocalTime, schedule.Timezone,
		)
		if resolveErr != nil {
			return nil, ErrInvalidRecurrence
		}
		if candidate.Before(startInstant) {
			continue
		}
		if candidate.After(until) {
			break
		}
		ordinal++
		if ordinal > schedule.Rule.MaxOccurrences {
			break
		}
		if (after.IsZero() || candidate.After(after)) && len(result) < limit {
			result = append(result, candidate)
		}
		if len(result) == limit || ordinal == schedule.Rule.MaxOccurrences {
			break
		}
	}
	return result, nil
}

func (schedule RecurringSchedule) validated() (time.Time, time.Time, map[time.Weekday]struct{}, map[int]struct{}, error) {
	if schedule.Timezone == "" || schedule.StartDate == "" || schedule.LocalTime == "" ||
		schedule.Rule.Interval < 1 || schedule.Rule.MaxOccurrences < 1 ||
		schedule.Rule.MaxOccurrences > MaxRecurrenceOccurrences || schedule.Rule.Until.IsZero() {
		return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
	}
	if _, err := time.LoadLocation(schedule.Timezone); err != nil {
		return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
	}
	startDay, err := time.Parse("2006-01-02", schedule.StartDate)
	if err != nil || startDay.Format("2006-01-02") != schedule.StartDate {
		return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
	}
	startInstant, err := ResolveLocal(schedule.StartDate, schedule.LocalTime, schedule.Timezone)
	if err != nil {
		return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
	}
	until := schedule.Rule.Until.UTC()
	if until.Before(startInstant) || until.After(startInstant.AddDate(maxRecurrenceYears, 0, 0)) {
		return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
	}
	weekdays := make(map[time.Weekday]struct{}, len(schedule.Rule.Weekdays))
	monthDays := make(map[int]struct{}, len(schedule.Rule.MonthDays))
	switch schedule.Rule.Frequency {
	case RecurrenceDaily:
		if schedule.Rule.Interval > 365 || len(schedule.Rule.Weekdays) != 0 || len(schedule.Rule.MonthDays) != 0 {
			return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
		}
	case RecurrenceWeekly:
		if schedule.Rule.Interval > 52 || len(schedule.Rule.Weekdays) == 0 || len(schedule.Rule.MonthDays) != 0 {
			return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
		}
		for _, weekday := range schedule.Rule.Weekdays {
			if weekday < time.Sunday || weekday > time.Saturday {
				return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
			}
			if _, duplicate := weekdays[weekday]; duplicate {
				return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
			}
			weekdays[weekday] = struct{}{}
		}
	case RecurrenceMonthly:
		if schedule.Rule.Interval > 12 || len(schedule.Rule.MonthDays) == 0 || len(schedule.Rule.Weekdays) != 0 {
			return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
		}
		for _, day := range schedule.Rule.MonthDays {
			if day < 1 || day > 31 {
				return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
			}
			if _, duplicate := monthDays[day]; duplicate {
				return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
			}
			monthDays[day] = struct{}{}
		}
	default:
		return time.Time{}, time.Time{}, nil, nil, ErrInvalidRecurrence
	}
	return startDay, startInstant, weekdays, monthDays, nil
}

func recurrenceDayMatches(
	start time.Time,
	candidate time.Time,
	rule RecurrenceRule,
	weekdays map[time.Weekday]struct{},
	monthDays map[int]struct{},
) bool {
	days := int(candidate.Sub(start).Hours() / 24)
	switch rule.Frequency {
	case RecurrenceDaily:
		return days%rule.Interval == 0
	case RecurrenceWeekly:
		_, selected := weekdays[candidate.Weekday()]
		return selected && (days/7)%rule.Interval == 0
	case RecurrenceMonthly:
		months := (candidate.Year()-start.Year())*12 + int(candidate.Month()-start.Month())
		_, selected := monthDays[candidate.Day()]
		return selected && months%rule.Interval == 0
	default:
		return false
	}
}

// CanonicalWeekdays returns a detached, sorted representation suitable for a
// stable persisted rule or audit record.
func (rule RecurrenceRule) CanonicalWeekdays() []time.Weekday {
	result := append([]time.Weekday(nil), rule.Weekdays...)
	sort.Slice(result, func(left, right int) bool { return result[left] < result[right] })
	return result
}

// CanonicalMonthDays returns a detached, sorted representation suitable for a
// stable persisted rule or audit record.
func (rule RecurrenceRule) CanonicalMonthDays() []int {
	result := append([]int(nil), rule.MonthDays...)
	sort.Ints(result)
	return result
}
