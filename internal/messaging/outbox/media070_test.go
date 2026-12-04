package outbox

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

var media070TestTopics = []string{
	"media.asset_registered.v1",
	"media.asset_retired.v1",
	"media.asset_grant_issued.v1",
	"media.asset_grant_revoked.v1",
	"media.asset_accessed.v1",
	"media.playback_requested.v1",
	"media.playback_operation_requested.v1",
	"media.playback_operation_completed.v1",
	"media.playback_event_received.v1",
}

type mediaActionFencedTestBinding struct {
	topic      string
	eventType  string
	siteField  string
	epochField string
}

var mediaActionFencedTestBindings = []mediaActionFencedTestBinding{
	{
		topic: "media.action_requested.v1", eventType: "media.action_requested",
		siteField: "site_id", epochField: "deployment_epoch",
	},
	{
		topic: "media.action_completed.v1", eventType: "media.action_completed",
		siteField: "origin_site_id", epochField: "origin_epoch",
	},
}

func media070Record(topic string) Record {
	record := validRecord()
	record.Topic = topic
	record.DeploymentEpoch = 7
	eventType := strings.TrimSuffix(topic, ".v1")
	record.Payload = []byte(fmt.Sprintf(
		`{"event_type":%q,"tenant_id":%q,"aggregate_id":%q,"payload":{"site_id":"tr-primary-1","deployment_epoch":7}}`,
		eventType, record.TenantID, record.AggregateID,
	))
	return record
}

func TestMedia070FencedTopicsPublishOnlyWithBoundEnvelopeEpochAndSite(t *testing.T) {
	t.Parallel()
	for _, topic := range media070TestTopics {
		topic := topic
		t.Run(topic, func(t *testing.T) {
			t.Parallel()
			record := media070Record(topic)
			repository := &relayRepository{records: []Record{record}}
			publisher := &relayPublisher{}
			count, err := newRelayForTest(t, repository, publisher).RunOnce(context.Background())
			if err != nil || count != 1 || publisher.calls != 1 || repository.marked != 1 || repository.failed != 0 {
				t.Fatalf("count=%d publish=%d mark=%d fail=%d err=%v", count, publisher.calls, repository.marked, repository.failed, err)
			}
		})
	}
}

func TestMedia070FencedTopicsRejectScopeEpochSiteAndSensitiveMaterial(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*Record)
	}{
		{"missing persisted epoch", func(record *Record) { record.DeploymentEpoch = 0 }},
		{"payload epoch mismatch", func(record *Record) {
			record.Payload = []byte(strings.ReplaceAll(string(record.Payload), `"deployment_epoch":7`, `"deployment_epoch":8`))
		}},
		{"invalid site", func(record *Record) {
			record.Payload = []byte(strings.ReplaceAll(string(record.Payload), "tr-primary-1", "TR_PRIMARY_1"))
		}},
		{"tenant mismatch", func(record *Record) {
			record.Payload = []byte(strings.ReplaceAll(string(record.Payload), record.TenantID, "a0000000-0000-4000-8000-000000000099"))
		}},
		{"aggregate mismatch", func(record *Record) {
			record.Payload = []byte(strings.ReplaceAll(string(record.Payload), record.AggregateID, "a0000000-0000-4000-8000-000000000099"))
		}},
		{"event type mismatch", func(record *Record) {
			record.Payload = []byte(strings.ReplaceAll(string(record.Payload), "media.asset_registered", "media.asset_retired"))
		}},
		{"raw token", func(record *Record) {
			record.Payload = []byte(strings.Replace(string(record.Payload), `"site_id"`, `"raw_token":"forbidden","site_id"`, 1))
		}},
		{"nested object key", func(record *Record) {
			record.Payload = []byte(strings.Replace(string(record.Payload), `"site_id"`, `"nested":{"object_key":"forbidden"},"site_id"`, 1))
		}},
		{"trailing document", func(record *Record) { record.Payload = append(record.Payload, []byte(` {}`)...) }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			record := media070Record("media.asset_registered.v1")
			test.mutate(&record)
			repository := &relayRepository{records: []Record{record}}
			publisher := &relayPublisher{}
			count, err := newRelayForTest(t, repository, publisher).RunOnce(context.Background())
			if err != nil || count != 0 || publisher.calls != 0 || repository.failed != 1 || repository.marked != 0 {
				t.Fatalf("count=%d publish=%d mark=%d fail=%d err=%v", count, publisher.calls, repository.marked, repository.failed, err)
			}
		})
	}
}

func TestMedia070TopicLookalikeNeverGainsEpochAuthority(t *testing.T) {
	t.Parallel()
	record := media070Record("media.playback_operation_requested.v1")
	record.Topic = "media.playback_operation_requested.v2"
	repository := &relayRepository{records: []Record{record}}
	publisher := &relayPublisher{}
	count, err := newRelayForTest(t, repository, publisher).RunOnce(context.Background())
	if err != nil || count != 0 || publisher.calls != 0 || repository.failed != 1 {
		t.Fatalf("count=%d publish=%d fail=%d err=%v", count, publisher.calls, repository.failed, err)
	}
}

func TestMediaActionFencedTopicsPublishAndMarkWithExactBoundEpoch(t *testing.T) {
	t.Parallel()
	for _, binding := range mediaActionFencedTestBindings {
		binding := binding
		for _, epoch := range []uint64{7, 9001} {
			epoch := epoch
			t.Run(fmt.Sprintf("%s/epoch-%d", binding.topic, epoch), func(t *testing.T) {
				t.Parallel()
				record := mediaActionFencedRecord(binding, epoch)
				repository := &relayRepository{records: []Record{record}}
				publisher := &relayPublisher{}
				count, err := newRelayForTest(t, repository, publisher).RunOnce(context.Background())
				if err != nil || count != 1 || publisher.calls != 1 || repository.marked != 1 ||
					repository.failed != 0 {
					t.Fatalf("count=%d publish=%d mark=%d fail=%d err=%v", count,
						publisher.calls, repository.marked, repository.failed, err)
				}
				if len(publisher.topics) != 1 || publisher.topics[0] != record.Topic ||
					len(publisher.keys) != 1 || publisher.keys[0] != record.PartitionKey ||
					len(publisher.payloads) != 1 || string(publisher.payloads[0]) != string(record.Payload) {
					t.Fatalf("published topics=%v keys=%v payloads=%q", publisher.topics,
						publisher.keys, publisher.payloads)
				}
			})
		}
	}
}

func TestMediaActionFencedTopicsRejectInvalidEventWithoutBrokerPublish(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*Record, string, string, string)
	}{
		{name: "zero persisted epoch", mutate: func(record *Record, _, _, _ string) {
			record.DeploymentEpoch = 0
		}},
		{name: "zero payload epoch", mutate: func(record *Record, _, _, epochField string) {
			replaceMediaActionFieldValue(record, epochField, "7", "0")
		}},
		{name: "payload epoch mismatch", mutate: func(record *Record, _, _, epochField string) {
			replaceMediaActionFieldValue(record, epochField, "7", "8")
		}},
		{name: "invalid site", mutate: func(record *Record, _, siteField, _ string) {
			replaceMediaActionFieldValue(record, siteField, `"tr-primary-1"`, `"TR_PRIMARY_1"`)
		}},
		{name: "site field lookalike", mutate: func(record *Record, _, siteField, _ string) {
			record.Payload = []byte(strings.Replace(string(record.Payload),
				fmt.Sprintf("%q", siteField), fmt.Sprintf("%q", siteField+"x"), 1))
		}},
		{name: "epoch field lookalike", mutate: func(record *Record, _, _, epochField string) {
			record.Payload = []byte(strings.Replace(string(record.Payload),
				fmt.Sprintf("%q", epochField), fmt.Sprintf("%q", epochField+"x"), 1))
		}},
		{name: "cross topic site field", mutate: func(record *Record, _, siteField, _ string) {
			crossField := "origin_site_id"
			if siteField == crossField {
				crossField = "site_id"
			}
			record.Payload = []byte(strings.Replace(string(record.Payload),
				fmt.Sprintf("%q", siteField), fmt.Sprintf("%q", crossField), 1))
		}},
		{name: "cross topic epoch field", mutate: func(record *Record, _, _, epochField string) {
			crossField := "origin_epoch"
			if epochField == crossField {
				crossField = "deployment_epoch"
			}
			record.Payload = []byte(strings.Replace(string(record.Payload),
				fmt.Sprintf("%q", epochField), fmt.Sprintf("%q", crossField), 1))
		}},
		{name: "event type mismatch", mutate: func(record *Record, eventType, _, _ string) {
			record.Payload = []byte(strings.Replace(string(record.Payload), eventType,
				"media.action_wrong", 1))
		}},
		{name: "tenant mismatch", mutate: func(record *Record, _, _, _ string) {
			record.Payload = []byte(strings.Replace(string(record.Payload), record.TenantID,
				"a0000000-0000-4000-8000-000000000099", 1))
		}},
		{name: "aggregate mismatch", mutate: func(record *Record, _, _, _ string) {
			record.Payload = []byte(strings.Replace(string(record.Payload), record.AggregateID,
				"a0000000-0000-4000-8000-000000000099", 1))
		}},
		{name: "forbidden nested key", mutate: func(record *Record, _, siteField, _ string) {
			record.Payload = []byte(strings.Replace(string(record.Payload), fmt.Sprintf("%q", siteField),
				`"nested":{"credential":"forbidden"},`+fmt.Sprintf("%q", siteField), 1))
		}},
		{name: "trailing document", mutate: func(record *Record, _, _, _ string) {
			record.Payload = append(record.Payload, []byte(` {}`)...)
		}},
		{name: "topic lookalike", mutate: func(record *Record, _, _, _ string) {
			record.Topic += ".lookalike"
		}},
	}
	for _, binding := range mediaActionFencedTestBindings {
		binding := binding
		for _, test := range tests {
			test := test
			t.Run(binding.topic+"/"+test.name, func(t *testing.T) {
				t.Parallel()
				record := mediaActionFencedRecord(binding, 7)
				test.mutate(&record, binding.eventType, binding.siteField, binding.epochField)
				repository := &relayRepository{records: []Record{record}}
				publisher := &relayPublisher{}
				count, err := newRelayForTest(t, repository, publisher).RunOnce(context.Background())
				if err != nil || count != 0 || publisher.calls != 0 || repository.marked != 0 ||
					repository.failed != 1 || len(repository.failures) != 1 ||
					repository.failures[0] != "INVALID_EVENT" {
					t.Fatalf("count=%d publish=%d mark=%d fail=%d codes=%v err=%v", count,
						publisher.calls, repository.marked, repository.failed, repository.failures, err)
				}
			})
		}
	}
}

func mediaActionFencedRecord(binding mediaActionFencedTestBinding, epoch uint64) Record {
	record := validRecord()
	record.Topic = binding.topic
	record.DeploymentEpoch = epoch
	record.Payload = []byte(fmt.Sprintf(
		`{"event_type":%q,"tenant_id":%q,"aggregate_id":%q,"payload":{%q:"tr-primary-1",%q:%d}}`,
		binding.eventType, record.TenantID, record.AggregateID,
		binding.siteField, binding.epochField, epoch,
	))
	return record
}

func replaceMediaActionFieldValue(record *Record, field, oldValue, newValue string) {
	record.Payload = []byte(strings.Replace(string(record.Payload),
		fmt.Sprintf("%q:%s", field, oldValue), fmt.Sprintf("%q:%s", field, newValue), 1))
}
