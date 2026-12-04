package campaign

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

var (
	ErrInvalidCalendar = errors.New("campaign: invalid tenant calendar")
	ErrQuietHours      = errors.New("campaign: scheduled inside quiet hours")
	ErrHoliday         = errors.New("campaign: scheduled on holiday")
)

const (
	// MaxTenantCalendarHolidays bounds both tenant input and the immutable
	// calendar copy retained by a scheduling operation.
	MaxTenantCalendarHolidays = 512
	maxCalendarSearchDays     = 370
	maxCalendarJumps          = 2*maxCalendarSearchDays + 4
	maxZonePeriods            = 32
	zoneResolutionWindow      = 48 * time.Hour
)

type TenantCalendar struct {
	Timezone   string
	QuietStart string
	QuietEnd   string
	Holidays   map[string]struct{}
}

// CompiledTenantCalendar is an immutable, validated scheduling view. Compile
// once per operation so caller-owned holiday maps cannot be changed midway
// through a multi-step scheduling decision.
type CompiledTenantCalendar struct {
	location   *time.Location
	quietStart int
	quietEnd   int
	holidays   map[string]struct{}
}

func (calendar TenantCalendar) Compile() (CompiledTenantCalendar, error) {
	if calendar.Timezone == "" || len(calendar.Holidays) > MaxTenantCalendarHolidays {
		return CompiledTenantCalendar{}, ErrInvalidCalendar
	}
	location, err := time.LoadLocation(calendar.Timezone)
	if err != nil {
		return CompiledTenantCalendar{}, ErrInvalidCalendar
	}
	start, err := minuteOfDay(calendar.QuietStart)
	if err != nil {
		return CompiledTenantCalendar{}, ErrInvalidCalendar
	}
	end, err := minuteOfDay(calendar.QuietEnd)
	if err != nil || start == end {
		return CompiledTenantCalendar{}, ErrInvalidCalendar
	}
	holidays := make(map[string]struct{}, len(calendar.Holidays))
	for holiday := range calendar.Holidays {
		parsed, parseErr := time.Parse("2006-01-02", holiday)
		if parseErr != nil || parsed.Format("2006-01-02") != holiday {
			return CompiledTenantCalendar{}, ErrInvalidCalendar
		}
		holidays[holiday] = struct{}{}
	}
	return CompiledTenantCalendar{
		location: location, quietStart: start, quietEnd: end, holidays: holidays,
	}, nil
}

func (calendar TenantCalendar) Validate() error {
	_, err := calendar.Compile()
	return err
}

func (calendar TenantCalendar) IsAllowed(at time.Time) (bool, string, error) {
	compiled, err := calendar.Compile()
	if err != nil {
		return false, "invalid_calendar", ErrInvalidCalendar
	}
	return compiled.IsAllowed(at)
}

func (calendar CompiledTenantCalendar) IsAllowed(at time.Time) (bool, string, error) {
	if at.IsZero() || calendar.location == nil {
		return false, "invalid_calendar", ErrInvalidCalendar
	}
	local := at.In(calendar.location)
	if _, holiday := calendar.holidays[local.Format("2006-01-02")]; holiday {
		return false, "holiday", ErrHoliday
	}
	minute := local.Hour()*60 + local.Minute()
	quiet := false
	if calendar.quietStart < calendar.quietEnd {
		quiet = minute >= calendar.quietStart && minute < calendar.quietEnd
	} else {
		quiet = minute >= calendar.quietStart || minute < calendar.quietEnd
	}
	if quiet {
		return false, "quiet_hours", ErrQuietHours
	}
	return true, "allowed", nil
}

// ResolveLocal is deterministic at timezone transitions: nonexistent wall
// times are rejected and ambiguous wall times choose the actual earliest UTC
// instant. Offset enumeration follows IANA zone boundaries and does not assume
// a one-hour daylight-saving transition.
func ResolveLocal(date, clock, timezone string) (time.Time, error) {
	day, err := time.Parse("2006-01-02", date)
	if err != nil || day.Format("2006-01-02") != date {
		return time.Time{}, ErrInvalidCalendar
	}
	minute, err := minuteOfDay(clock)
	if err != nil {
		return time.Time{}, ErrInvalidCalendar
	}
	location, err := time.LoadLocation(timezone)
	if err != nil {
		return time.Time{}, ErrInvalidCalendar
	}
	candidates, _, err := localCandidates(day, minute, location)
	if err != nil || len(candidates) == 0 {
		return time.Time{}, ErrInvalidCalendar
	}
	return candidates[0], nil
}

func (calendar TenantCalendar) NextAllowed(from time.Time) (time.Time, error) {
	compiled, err := calendar.Compile()
	if err != nil {
		return time.Time{}, ErrInvalidCalendar
	}
	return compiled.NextAllowed(from)
}

func (calendar CompiledTenantCalendar) NextAllowed(from time.Time) (time.Time, error) {
	allowed, _, err := calendar.nextAllowed(from)
	return allowed, err
}

// nextAllowed jumps across whole holiday dates and quiet intervals. The jump
// count is returned for a white-box complexity test; production callers use
// NextAllowed.
func (calendar CompiledTenantCalendar) nextAllowed(from time.Time) (time.Time, int, error) {
	if from.IsZero() || calendar.location == nil {
		return time.Time{}, 0, ErrInvalidCalendar
	}
	candidate := ceilUTCMinute(from)
	firstLocalDay := wallDate(candidate.In(calendar.location))
	lastLocalDay := firstLocalDay.AddDate(0, 0, maxCalendarSearchDays)
	for jumps := 0; jumps < maxCalendarJumps; jumps++ {
		candidateDay := wallDate(candidate.In(calendar.location))
		if candidateDay.Before(firstLocalDay) || candidateDay.After(lastLocalDay) {
			return time.Time{}, jumps, ErrInvalidCalendar
		}
		allowed, reason, _ := calendar.IsAllowed(candidate)
		if allowed {
			return candidate, jumps, nil
		}
		local := candidate.In(calendar.location)
		day := wallDate(local)
		var targetDay time.Time
		var targetMinute int
		switch reason {
		case "holiday":
			targetDay = day.AddDate(0, 0, 1)
			targetMinute = 0
		case "quiet_hours":
			targetDay = day
			targetMinute = calendar.quietEnd
			minute := local.Hour()*60 + local.Minute()
			if calendar.quietStart > calendar.quietEnd && minute >= calendar.quietStart {
				targetDay = targetDay.AddDate(0, 0, 1)
			}
		default:
			return time.Time{}, jumps, ErrInvalidCalendar
		}
		next, resolveErr := firstInstantAtOrAfterWall(targetDay, targetMinute, calendar.location, candidate)
		if resolveErr != nil || !next.After(candidate) {
			return time.Time{}, jumps, ErrInvalidCalendar
		}
		candidate = next
	}
	return time.Time{}, maxCalendarJumps, ErrInvalidCalendar
}

func ceilUTCMinute(value time.Time) time.Time {
	result := value.UTC().Truncate(time.Minute)
	if result.Before(value.UTC()) {
		result = result.Add(time.Minute)
	}
	return result
}

func wallDate(value time.Time) time.Time {
	return time.Date(value.Year(), value.Month(), value.Day(), 0, 0, 0, 0, time.UTC)
}

func firstInstantAtOrAfterWall(
	day time.Time,
	minute int,
	location *time.Location,
	notBefore time.Time,
) (time.Time, error) {
	candidates, transitions, err := localCandidates(day, minute, location)
	if err != nil {
		return time.Time{}, ErrInvalidCalendar
	}
	for _, candidate := range candidates {
		if !candidate.Before(notBefore) {
			return candidate, nil
		}
	}
	// A quiet-hours endpoint may itself be inside a timezone gap. In that case
	// the first minute at or after the offset transition is the first possible
	// legal wall minute. A completely skipped local date also lands here.
	for _, transition := range transitions {
		candidate := ceilUTCMinute(transition)
		if candidate.Before(notBefore) || !wallAtOrAfter(candidate.In(location), day, minute) {
			continue
		}
		return candidate, nil
	}
	return time.Time{}, ErrInvalidCalendar
}

func wallAtOrAfter(local time.Time, day time.Time, minute int) bool {
	localDay := wallDate(local)
	if localDay.After(day) {
		return true
	}
	return localDay.Equal(day) && local.Hour()*60+local.Minute() >= minute
}

func localCandidates(
	day time.Time,
	minute int,
	location *time.Location,
) ([]time.Time, []time.Time, error) {
	if location == nil || minute < 0 || minute >= 24*60 {
		return nil, nil, ErrInvalidCalendar
	}
	naive := time.Date(day.Year(), day.Month(), day.Day(), minute/60, minute%60, 0, 0, time.UTC)
	offsets, transitions, err := zoneOffsetsNear(naive, location)
	if err != nil {
		return nil, nil, ErrInvalidCalendar
	}
	seen := make(map[time.Time]struct{}, len(offsets))
	candidates := make([]time.Time, 0, 2)
	for offset := range offsets {
		candidate := naive.Add(-time.Duration(offset) * time.Second).UTC()
		local := candidate.In(location)
		if local.Year() != day.Year() || local.Month() != day.Month() || local.Day() != day.Day() ||
			local.Hour() != minute/60 || local.Minute() != minute%60 || local.Second() != 0 {
			continue
		}
		if _, duplicate := seen[candidate]; duplicate {
			continue
		}
		seen[candidate] = struct{}{}
		candidates = append(candidates, candidate)
	}
	sort.Slice(candidates, func(left, right int) bool { return candidates[left].Before(candidates[right]) })
	sort.Slice(transitions, func(left, right int) bool { return transitions[left].Before(transitions[right]) })
	return candidates, transitions, nil
}

func zoneOffsetsNear(around time.Time, location *time.Location) (map[int]struct{}, []time.Time, error) {
	start := around.UTC().Add(-zoneResolutionWindow)
	end := around.UTC().Add(zoneResolutionWindow)
	cursor := start
	offsets := make(map[int]struct{}, 3)
	transitions := make([]time.Time, 0, 2)
	for periods := 0; periods < maxZonePeriods && cursor.Before(end); periods++ {
		localized := cursor.In(location)
		_, offset := localized.Zone()
		offsets[offset] = struct{}{}
		_, periodEnd := localized.ZoneBounds()
		if periodEnd.IsZero() || !periodEnd.Before(end) {
			return offsets, transitions, nil
		}
		periodEnd = periodEnd.UTC()
		if !periodEnd.After(cursor) {
			return nil, nil, ErrInvalidCalendar
		}
		transitions = append(transitions, periodEnd)
		cursor = periodEnd
	}
	if cursor.Before(end) {
		return nil, nil, ErrInvalidCalendar
	}
	return offsets, transitions, nil
}

func minuteOfDay(value string) (int, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return 0, ErrInvalidCalendar
	}
	hour, hourErr := strconv.Atoi(parts[0])
	minute, minuteErr := strconv.Atoi(parts[1])
	if hourErr != nil || minuteErr != nil || hour < 0 || hour > 23 || minute < 0 || minute > 59 ||
		fmt.Sprintf("%02d:%02d", hour, minute) != value {
		return 0, ErrInvalidCalendar
	}
	return hour*60 + minute, nil
}
