// Part of the fork of benerages, under the Apache License, Version 2.0, see LICENSE

package models

import (
	"encoding/json"
	"testing"
)

func TestEventType(t *testing.T) {
	for given, want := range map[string]string{
		"parametername": "parameterName", "parameterName": "parameterName",
		"parametervalue": "parameterValue", "parameterValue": "parameterValue",
		"source": "source", "url": "url", "other": "other", "": "",
	} {
		if got := NormalizeEventType(given); got != want {
			t.Errorf("%q becomes %q instead of %q", given, got, want)
		}
		var decisions Decisions // as stored by earlier versions
		data := `{"decisions":[{"id":"1","decision":"benign","eventType":"` + given + `","eventTitle":"q","enforced":true}]}`
		if err := json.Unmarshal([]byte(data), &decisions); err != nil {
			t.Fatal(err)
		}
		got := decisions.Decisions[0]
		if got.EventType != want || got.ID != "1" || got.Decision != "benign" || got.EventTitle != "q" || !got.Enforced {
			t.Errorf("%q is read as %+v", given, got)
		}
	}
}
