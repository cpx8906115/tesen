package main

import (
	"encoding/json"
	"testing"
)

// Bot API 10.5: getMe returns BotFullInfo with active_usernames.
func TestTGBotFullInfo(t *testing.T) {
	var me tgBotFullInfo
	raw := []byte(`{"id":42,"is_bot":true,"first_name":"Tesen","active_usernames":["tesen_bot"],"can_join_groups":true,"supports_inline_queries":true,"needs_inline_query_location":true,"has_topic_sidebar":true}`)
	if err := json.Unmarshal(raw, &me); err != nil {
		t.Fatal(err)
	}
	if me.ID != 42 || !me.IsBot || me.primaryUsername() != "tesen_bot" ||
		!me.CanJoinGroups || !me.SupportsInlineQueries || !me.HasTopicSidebar {
		t.Fatalf("me = %+v", me)
	}
}
