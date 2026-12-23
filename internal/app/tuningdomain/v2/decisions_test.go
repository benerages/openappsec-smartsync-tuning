// Part of the fork of benerages, under the Apache License, Version 2.0, see LICENSE

package tuning

import (
	"context"
	"reflect"
	"testing"

	"openappsec.io/errors"
	"openappsec.io/smartsync-tuning/models"
)

// storage keeps the suggestions and decisions of one asset
type storage struct {
	RepositoryV2
	S3Repo
	attributes models.Attributes
	file       []models.TuneEvent // for the agent
	readError  error
	writeError error
}

func (s *storage) GetAssetData(_ context.Context, what models.ReportedAssetType, _, _ string, out interface{}) error {
	events := s.attributes.TuningEvents
	if what == models.ReportTuningDecided {
		events = s.attributes.TuningEventsDecided
	}
	*out.(*[]models.TuneEvent) = append([]models.TuneEvent{}, events...)
	return nil
}

func (s *storage) ReportAsset(_ context.Context, what models.ReportedAssetType, _, _ string, data interface{}) error {
	if s.writeError != nil {
		return s.writeError
	}
	if what == models.ReportTuningDecided {
		s.attributes.TuningEventsDecided = data.([]models.TuneEvent)
	} else {
		s.attributes.TuningEvents = data.([]models.TuneEvent)
	}
	return nil
}

func (s *storage) GetDecisions(context.Context, string, string) (models.Decisions, error) {
	return models.Decisions{Decisions: append([]models.TuneEvent{}, s.file...)}, s.readError
}

func (s *storage) PostDecisions(_ context.Context, _, _ string, decisions models.Decisions) error {
	s.file = decisions.Decisions
	return nil
}

// as in the adapter: these read and write the whole file
func (s *storage) AppendDecisions(_ context.Context, _, _ string, decisions []models.TuneEvent) error {
	s.file = append(s.file, decisions...)
	return nil
}

func (s *storage) RemoveDecisions(_ context.Context, _, _ string, decisions []models.TuneEvent) error {
	for _, decision := range decisions {
		for i, event := range s.file {
			if event.EventTitle == decision.EventTitle && event.EventType == decision.EventType {
				s.file = append(s.file[:i:i], s.file[i+1:]...)
				break
			}
		}
	}
	return nil
}

func event(id, title, severity, decision string) models.TuneEvent {
	return models.TuneEvent{ID: id, EventType: models.EventTypeParamName, EventTitle: title, Severity: severity, Decision: decision}
}

func decide(t *testing.T, s *storage, events ...models.TuneEvent) {
	t.Helper()
	if err := NewStandAlone(nil, nil, s, nil, s, nil).PostTuningEvents(context.Background(), "T", "A", "", events); err != nil {
		t.Fatal(err)
	}
}

func list(events []models.TuneEvent) []string {
	result := []string{}
	for _, e := range events {
		result = append(result, e.EventTitle+" "+e.Decision)
	}
	return result
}

func expect(t *testing.T, what string, events []models.TuneEvent, want ...string) {
	t.Helper()
	if got := list(events); !reflect.DeepEqual(got, append([]string{}, want...)) {
		t.Errorf("%v: %v instead of %v", what, got, want)
	}
}

func TestOneDecisionForAllSeverities(t *testing.T) {
	high, critical := event("1", "q", "high", ""), event("2", "q", "critical", "")
	s := &storage{attributes: models.Attributes{TuningEvents: []models.TuneEvent{high, critical, event("3", "other", "high", "")}}}
	high.Decision, critical.Decision = "benign", "benign"
	decide(t, s, high, critical)
	expect(t, "file", s.file, "q benign")
	expect(t, "decided", s.attributes.TuningEventsDecided, "q benign")
	expect(t, "undecided", s.attributes.TuningEvents, "other ")

	high.Decision = "malicious"
	decide(t, s, high)
	expect(t, "file after a change", s.file, "q malicious")
	expect(t, "decided after a change", s.attributes.TuningEventsDecided, "q malicious")
}

func TestChangeRemovesContradictions(t *testing.T) { // which earlier versions have stored
	both := []models.TuneEvent{event("1", "q", "high", "benign"), event("2", "q", "critical", "malicious")}
	s := &storage{file: both, attributes: models.Attributes{TuningEventsDecided: both}}
	decide(t, s, event("1", "q", "high", "malicious"))
	expect(t, "file", s.file, "q malicious")
}

func TestTakeBack(t *testing.T) {
	decided := []models.TuneEvent{event("1", "q", "high", "benign"), event("2", "other", "high", "benign")}
	s := &storage{file: decided, attributes: models.Attributes{TuningEventsDecided: decided}}
	decide(t, s, event("1", "q", "high", models.DecisionUnknown))
	expect(t, "file", s.file, "other benign")
	expect(t, "decided", s.attributes.TuningEventsDecided, "other benign")
	expect(t, "undecided", s.attributes.TuningEvents, "q "+models.DecisionUnknown)
}

func TestSameDecisionWritesTheFileAgain(t *testing.T) { // which gives an old spelling of the type the new one
	decided := []models.TuneEvent{event("1", "q", "high", "benign")}
	written := &countingStorage{storage: storage{file: decided, attributes: models.Attributes{TuningEventsDecided: decided}}}
	if err := NewStandAlone(nil, nil, written, nil, written, nil).PostTuningEvents(
		context.Background(), "T", "A", "", decided); err != nil {
		t.Fatal(err)
	}
	expect(t, "file", written.file, "q benign")
	if written.count == 0 {
		t.Error("the file is not written")
	}
}

type countingStorage struct {
	storage
	count int
}

func (s *countingStorage) PostDecisions(ctx context.Context, tenant, asset string, decisions models.Decisions) error {
	s.count++
	return s.storage.PostDecisions(ctx, tenant, asset, decisions)
}

func TestMissingIDMatchesNothingElse(t *testing.T) {
	s := &storage{attributes: models.Attributes{TuningEvents: []models.TuneEvent{event("", "first", "high", ""), event("", "q", "high", "")}}}
	decide(t, s, event("", "q", "high", "benign"))
	expect(t, "file", s.file, "q benign")
	expect(t, "undecided", s.attributes.TuningEvents, "first ")
}

func TestStorageErrorsAreReported(t *testing.T) {
	for name, s := range map[string]*storage{
		"read":  {readError: errors.New("status 500")},
		"write": {writeError: errors.New("status 500")},
	} {
		s.attributes.TuningEvents = []models.TuneEvent{event("1", "q", "high", "")}
		s.file = []models.TuneEvent{event("2", "other", "high", "benign")}
		err := NewStandAlone(nil, nil, s, nil, s, nil).PostTuningEvents(
			context.Background(), "T", "A", "", []models.TuneEvent{event("1", "q", "high", "benign")})
		if err == nil {
			t.Errorf("%v: no error", name)
		}
		if name == "read" {
			expect(t, "file", s.file, "other benign")
		}
	}
}

type logs struct {
	LogRepositoryAdapter
	last *models.AgentMessage
}

func (l *logs) InsertLog(_ context.Context, message *models.AgentMessage) error {
	l.last = message
	return nil
}

func TestSlashAtTheEndOfAssetIDs(t *testing.T) {
	for _, source := range []string{"", "example.com/", "a/"} {
		l := &logs{}
		message := &models.AgentMessage{Log: &models.LogMsg{}}
		message.Log.EventSource.AssetID, message.Log.EventData.AssetID = source, "example.com/"
		if err := NewStandAlone(nil, l, nil, nil, nil, nil).HandleLog(context.Background(), message); err != nil {
			t.Fatal(err)
		}
		if got := l.last.Log.EventData.AssetID; got != "example.com" {
			t.Errorf("source %q: %q", source, got)
		}
	}
}

func TestReviewReportsStorageErrors(t *testing.T) {
	s := &storage{readError: errors.New("status 500")}
	if got, err := NewStandAlone(nil, nil, s, nil, s, nil).GetTuningEventsReview(context.Background(), "T", "A", ""); err == nil {
		t.Errorf("no error, but %s", got)
	}
}
