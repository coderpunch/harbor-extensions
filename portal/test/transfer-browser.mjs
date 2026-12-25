// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import {modelPreview} from './transfer-fixture.mjs';

export async function testManifest(dialog, button, transfer) {
    const card = transfer('models');
    await card.getByText('Source · Hugging Face · ' + modelPreview.source).waitFor();
    await card.getByText('Revision · ' + modelPreview.revision).waitFor();
    await card.getByText('Licenses · mit').waitFor();
    await card.getByText('Manifest · ' + modelPreview.manifest.digest).waitFor();
    await card.getByText('Review 2 files · 125 bytes').click();
    const rows = card.locator('details li');
    await rows.last().waitFor();
    assert.equal(await rows.count(), 2);
    for (const [index, file] of modelPreview.manifest.files.entries()) {
        const item = rows.nth(index);
        await item.getByText(file.path, {exact:true}).waitFor();
        await item.getByText(file.object, {exact:true}).waitFor();
        await item.getByText(file.size + ' bytes', {exact:true}).waitFor();
    }
    await card.getByText('Run now').click();
    const review = dialog.locator('.cp-confirm');
    await review.getByText('2 files · 125 bytes', {exact:false}).waitFor();
    await review.getByText(modelPreview.manifest.digest, {exact:false}).waitFor();
    await button('Back').click();
    for (const name of ['unapproved','changed']) {
        const invalid = transfer(name);
        await invalid.getByText('Model preview unavailable or invalid.', {exact:false}).waitFor();
        assert.equal(await invalid.getByText('Run now').count(), 0);
        assert.equal(await invalid.getByText('Save schedule').count(), 0);
    }
}

export async function testRepairs(dialog, button, card, features, changes, confirm) {
    const model = features.profiles[1];
    const cron = '0 30 2 * * *';
    const setPolicy = async (status, id, active) => {
        Object.assign(model, {schedule_id:id, schedule:cron, schedule_status:status, schedule_active:active, schedule_profile_changed:true});
        await button('Refresh').click();
        await card.getByText('Schedule · ' + status + ' · ' + id).waitFor();
        assert.equal(await card.getByText('Save schedule').count(), 0);
        assert.equal(await card.getByText('Stop schedule').count(), 0);
    };
    await card.getByText('Run now').click();
    await confirm();
    assert.equal(changes.at(-1).profileFingerprint, model.profileFingerprint);
    assert.equal(model.status, 'Running');
    await setPolicy('Unavailable', '1'.repeat(24));
    assert.equal(await button('Repair schedule').count(), 0);
    await setPolicy('Missing', 'bad-id');
    assert.equal(await button('Repair schedule').count(), 0);
    await setPolicy('Missing', '2'.repeat(24), true);
    const activeWarning = 'The policy is active. Recurring transfers can still run';
    await card.getByText(activeWarning, {exact:false}).waitFor();
    await button('Repair schedule').click();
    await dialog.locator('.cp-confirm').getByText(activeWarning, {exact:false}).waitFor();
    await button('Back').click();
    assert.equal(model.schedule_id, '2'.repeat(24));
    await button('Repair schedule').click();
    model.schedule_id = '3'.repeat(24);
    await button('Confirm').click();
    await dialog.getByText('Schedule repair could not be confirmed.', {exact:false}).waitFor();
    assert.equal(model.schedule_id, '3'.repeat(24));
    for (const [index,status] of ['Stopped','Missing','Untracked'].entries()) {
        const id = String(4 + index).repeat(24);
        await setPolicy(status, id, status === 'Untracked');
        const detail = status === 'Untracked' ? 'an active policy without a matching saved schedule' : 'Jobservice found no active policy.';
        await card.getByText(detail, {exact:false}).waitFor();
        await button('Repair schedule').click();
        await dialog.locator('.cp-confirm').getByText(detail, {exact:false}).waitFor();
        await dialog.locator('.cp-confirm').getByText(id, {exact:false}).waitFor();
        await dialog.locator('.cp-confirm').getByText('This schedule uses a previous profile.', {exact:false}).waitFor();
        const revision = features.revision;
        await button('Confirm').click();
        await dialog.getByText('Schedule repaired.', {exact:false}).waitFor();
        assert.deepEqual(changes.at(-1), {action:'repair', profile:'models', scheduleID:id, revision});
        assert.equal(model.schedule_id, '');
        assert.equal(model.status, 'Running');
    }
    const next = changes.length;
    await card.getByLabel('Recurring schedule in UTC').fill(cron);
    await card.getByText('Save schedule').click();
    await confirm();
    assert.deepEqual(changes.slice(next).map(change => change.action), ['schedule']);
    assert.equal(model.schedule, cron);
    assert.equal(await card.getByText('Save schedule').count(), 0);
    Object.assign(model, {schedule_id:'f'.repeat(24), schedule_status:'Missing'});
}
