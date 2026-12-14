from copy import deepcopy

from parent_ui.models.policy import validate


class Draft:
    def __init__(self, policy):
        self.saved = policy
        self.values = policy.to_json()

    def changes(self, keys):
        return {k: deepcopy(self.values[k]) for k in keys if self.values[k] != self.saved.data[k]}


class PolicyState:
    def __init__(self, client):
        self.client = client
        self.drafts = {}

    def get(self, child_id):
        if child_id not in self.drafts:
            self.reload(child_id)
        return self.drafts[child_id]

    def reload(self, child_id):
        self.drafts[child_id] = Draft(self.client.get_policy(child_id))

    def save(self, child_id, keys):
        draft = self.get(child_id)
        patch = draft.changes(keys)
        if not patch:
            return
        validate(patch)
        other = draft.changes(set(draft.values) - set(keys))
        result = self.client.update_policy(child_id, patch, draft.saved.version)
        fresh = Draft(result)
        fresh.values.update(other)
        self.drafts[child_id] = fresh
