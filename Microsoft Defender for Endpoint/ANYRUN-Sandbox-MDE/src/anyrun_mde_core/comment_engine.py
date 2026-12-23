import hashlib
import json
import re

from .comment_catalog import catalogue_pages, select_keys, sync_registry
from .comment_commands import command_id, job_id, parse_command, parse_time
from .comment_discovery import active_alert, command_candidates
from .evidence_targets import AmbiguousTarget, resolve_target
from .manual_comments import post_once, short_label
from .timestamps import stamp, utc_now
from .utils import valid_file_name


class CommentEngine:
    def __init__(self, client, store, queue, *, authors, start_at, now=utc_now):
        self.start_at = parse_time(start_at)
        self.client = client
        self.store = store
        self.queue = queue
        self.authors = {author.casefold() for author in authors}
        self.now = now

    def run_alert(self, portal_alert_id):
        mde = self.client.get_alert(portal_alert_id)
        if mde.get('id') != portal_alert_id:
            raise ValueError('MDE returned a different alert ID.')
        if mde.get('detectionSource') not in {'WindowsDefenderAtp', 'WindowsDefenderAv'}:
            raise ValueError('Unsupported detectionSource.')
        if not active_alert(mde):
            return {
                'alert_id': portal_alert_id,
                'handled_commands': 0,
                'skipped': 'inactive_status',
            }
        candidates = command_candidates(mde, self.authors, stamp(self.start_at), self.now())
        if not candidates:
            return {'alert_id': portal_alert_id, 'handled_commands': 0, 'skipped': 'no_commands'}
        key = hashlib.sha256(
            json.dumps([self.client.tenant, 'mde', portal_alert_id]).encode()
        ).hexdigest()
        state = self.store.load(key) or {'commands': {}}
        if all(
            state['commands']
            .get(command_id(self.client.tenant, 'mde', portal_alert_id, item), {})
            .get('state')
            == 'done'
            for item in candidates
        ):
            return {
                'alert_id': portal_alert_id,
                'handled_commands': len(state['commands']),
                'skipped': 'already_handled',
            }
        _, active = sync_registry(state, mde)
        self.store.save(key, state)
        for comment in sorted(candidates, key=lambda candidate: parse_time(candidate['time'])):
            cid = command_id(self.client.tenant, 'mde', portal_alert_id, comment)
            entry = state['commands'].get(cid)
            if entry and entry.get('state') == 'done':
                continue
            if not entry:
                entry = self._command_entry(comment, mde, cid, state, active)
                if entry is None:
                    continue
                state['commands'][cid] = entry
                self.store.save(key, state)
            self._deliver(entry, cid, portal_alert_id, state, key)
            state['commands'][cid] = {'state': 'done'}
            self.store.save(key, state)
        return {
            'alert_id': portal_alert_id,
            'handled_commands': len(state['commands']),
            'available_objects': len(active),
        }

    def _command_entry(self, comment, mde, cid, state, active):
        try:
            command = parse_command(comment['text'])
            if command is None:
                return None
            return self._prepare(
                command, mde, cid, state, comment_time=comment['time'], active=active
            )
        except AmbiguousTarget as error:
            matches = {alias: obj for alias, obj in active.items() if obj in error.matches}
            pages = catalogue_pages(matches, mde)
            return {
                'state': 'pending',
                'text_pages': [
                    'ANY.RUN selection is ambiguous. Nothing was submitted.\n'
                    'Choose a listed key, or use a full path / SHA-256.\n\n' + page
                    for page in pages
                ],
                'publish_keys': list(matches),
                'published_pages': 0,
            }
        except ValueError as error:
            return {'state': 'pending', 'text': f'ANY.RUN command rejected: {error}'}

    def _prepare(self, command, mde, cid, state, *, comment_time, active):
        if command['action'] == 'list':
            if any(':' in obj.get('fileName', '') for obj in active.values()):
                platform = self.client.get_machine_platform(mde['machineId'])
                active = {
                    key: obj
                    for key, obj in active.items()
                    if obj['type'] != 'File' or valid_file_name(obj['fileName'], platform)
                }
            return {
                'state': 'pending',
                'text_pages': catalogue_pages(active, mde),
                'publish_keys': list(active),
                'published_pages': 0,
            }
        platform = self.client.get_machine_platform(mde['machineId'])
        if command['action'] == 'target':
            selected = resolve_target(command['target'], mde, platform)
            description = short_label(selected[0].get('fileName') or selected[0].get('url') or '')
        else:
            selected = select_keys(
                state['registry'], command['keys'], active, comment_time, platform
            )
            description = ', '.join(command['keys'])
        return {
            'state': 'pending',
            'text': f'ANY.RUN: Queued\n\nEvidence:\n{description}',
            'payload': {
                'job_id': job_id(cid),
                'alert_id': mde['id'],
                'alert_source': mde['detectionSource'],
                'machine_os_platform': platform,
                'selected_evidence': selected,
                'manual_request_id': cid,
            },
        }

    def _post_once(self, text, identity, portal_alert_id):
        comment = post_once(
            self.client, portal_alert_id, text, identity, before_post=self.store.assert_owned
        )
        return comment['time'] if comment and comment['time'] else self.now()

    def _publish_pages(self, entry, cid, portal_alert_id, state, key):
        for index in range(entry.get('published_pages', 0), len(entry['text_pages'])):
            timestamp = self._post_once(
                entry['text_pages'][index], f'[ANYRUN-COMMENTS {cid}-{index}]', portal_alert_id
            )
            entry['published_pages'] = index + 1
            for alias in entry.get('publish_keys', []):
                if re.search(rf'(?m)^{re.escape(alias)}:', entry['text_pages'][index]):
                    state['registry']['published'].setdefault(alias, timestamp)
            self.store.save(key, state)

    def _deliver(self, entry, cid, portal_alert_id, state, key):
        if entry.get('payload'):
            self.store.assert_owned()
            self.queue.enqueue(entry['payload'])
            del entry['payload']
            # Persist dispatch before attempting a reply that may fail independently.
            self.store.save(key, state)
        if 'text_pages' in entry:
            self._publish_pages(entry, cid, portal_alert_id, state, key)
        else:
            self._post_once(entry['text'], f'[ANYRUN-COMMENTS {cid}]', portal_alert_id)
