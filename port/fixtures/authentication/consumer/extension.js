const assert = require('node:assert/strict');
const vscode = require('vscode');
const auth = vscode.authentication;
const get = options => auth.getSession('synthetic', ['read'], options);

async function observe(label, action) {
	const event = new Promise(resolve => {
		const subscription = auth.onDidChangeSessions(change => {
			subscription.dispose();
			resolve(change);
		});
	});
	const result = await action();
	assert.deepEqual(await event, { provider: { id: 'synthetic', label } });
	return result;
}

async function checkPersistence(phase, extension, context) {
	const silent = await get({ silent: true });
	assert.equal(extension.isActive, true);
	const provider = extension.exports;
	if (phase === 'revoked') {
		assert.equal(silent, undefined);
		assert.equal((await auth.getAccounts('synthetic'))[0].id, 'persistent');
		return;
	}
	if (phase === 'grant') {
		assert.equal(silent, undefined);
	} else {
		assert.equal(silent?.id, phase);
	}
	assert.equal((await get({ createIfNone: true })).id, phase);
	assert.equal(await provider.asOtherExtension({ silent: true }), undefined);
	if (phase === 'window') {
		await assert.rejects(provider.asOtherExtension({ createIfNone: true }), /did not consent/);
		context.subscriptions.push(vscode.commands.registerCommand('test.isRevoked', async () => (await get({ silent: true })) === undefined));
	} else if (phase === 'remove') {
		await observe('Synthetic', provider.remove);
	}
}

exports.activate = async context => {
	const extension = vscode.extensions.getExtension('test.provider');
	assert.equal(extension.isActive, false);
	const phase = process.env.RSCODE_TEST_AUTH_PHASE;
	if (phase && phase !== 'lifecycle') {
		return checkPersistence(phase, extension, context);
	}
	assert.equal(await get({ _workbenchOnly: true }), undefined);
	if (process.env.RSCODE_TEST_AUTHENTICATION === '0') {
		assert.equal(await get({ createIfNone: true }), undefined);
		assert.deepEqual(await auth.getAccounts('synthetic'), []);
		assert.equal(extension.isActive, false);
		return;
	}
	assert.equal(extension.isActive, true);
	const provider = extension.exports;
	assert.equal(provider.lookups[0].options.silent, true);
	assert.equal('_workbenchOnly' in provider.lookups[0].options, false);
	await assert.rejects(get({ silent: true, createIfNone: true }));
	assert.equal(provider.lookups.length, 1);

	await assert.rejects(get({ createIfNone: true }));
	assert.deepEqual(await auth.getAccounts('synthetic'), []);
	const session = await observe('Synthetic', () => get({ createIfNone: true }));
	assert.equal(session.accessToken, 'synthetic-only');
	assert.equal('refreshToken' in session, false);
	assert.deepEqual(session.scopes, ['read']);
	assert.deepEqual(await get({ silent: true }), session);
	assert.equal(await provider.asOtherExtension({ silent: true }), undefined);
	await assert.rejects(provider.asOtherExtension({ createIfNone: true }), /did not consent/);
	assert.equal(await provider.asOtherExtension({ silent: true }), undefined);
	await assert.rejects(get({ account: { id: 'account', label: 'Different' }, silent: true }));
	await assert.rejects(auth.getSession('synthetic', ['fail']), /Authentication provider request failed/);
	const accounts = await auth.getAccounts('synthetic');
	assert.deepEqual(accounts, [{ id: 'account', label: 'Test', icon: undefined }]);
	assert.equal(provider.lookups.at(-1).scopes, undefined);

	await observe('Synthetic', provider.change);
	assert.equal((await get({ silent: true })).accessToken, 'synthetic-rotated');
	await observe('Replacement', provider.replace);
	assert.equal(await get({ silent: true }), undefined);
	const authorized = await observe('Replacement', () => get({ createIfNone: true }));
	assert.equal(authorized.accessToken, 'synthetic-rotated');
	const fresh = await observe('Replacement', () => get({ forceNewSession: true }));
	assert.equal(fresh.id, 'two');
	assert.deepEqual(await get({ silent: true }), fresh);
	await observe('Replacement', provider.remove);
	assert.equal(await get({ silent: true }), undefined);
	await observe('Replacement', provider.restore);
	assert.equal(await get({ silent: true }), undefined);
	provider.revokeNext();
	await assert.rejects(get({ forceNewSession: true }), /provider or session changed/);
	await observe('Replacement', provider.restore);
	assert.equal(await get({ silent: true }), undefined);
};
