const vscode = require('vscode');

exports.activate = context => {
	let session, removed, registration, changes, revokeDuringCreation;
	const phase = process.env.RSCODE_TEST_AUTH_PHASE;
	if (phase && phase !== 'lifecycle') {
		// Each host sees a new session for the same provider account.
		session = {
			id: phase, scopes: ['read'], account: { id: 'persistent', label: 'Persistent' },
			accessToken: 'synthetic-only', refreshToken: 'synthetic-private'
		};
	}
	const lookups = [];
	async function removeSession() {
		removed = session;
		changes.fire({ removed: [session] });
		session = undefined;
	}
	function register(label) {
		changes = new vscode.EventEmitter();
		registration = vscode.authentication.registerAuthenticationProvider('synthetic', label, {
			onDidChangeSessions: changes.event,
			async getSessions(scopes, options) {
				lookups.push({ scopes, options });
				if (scopes?.includes('fail')) throw new Error('synthetic-private');
				return session ? [session] : [];
			},
			async createSession(scopes) {
				const old = session;
				session = {
					id: revokeDuringCreation ? 'revoked' : old ? 'two' : 'one', scopes, account: { id: 'account', label: 'Test' },
					accessToken: 'synthetic-only', refreshToken: 'synthetic-private'
				};
				changes.fire({ added: [session], removed: old ? [old] : [] });
				if (revokeDuringCreation) {
					await removeSession();
					return removed;
				}
				return session;
			},
			removeSession
		});
		context.subscriptions.push(changes, registration);
	}
	register('Synthetic');
	return {
		lookups,
		// The same display name as the consumer, but a different extension id.
		asOtherExtension: options => vscode.authentication.getSession('synthetic', ['read'], options),
		change() {
			session.accessToken = 'synthetic-rotated';
			changes.fire({ changed: [session] });
		},
		replace() {
			registration.dispose();
			register('Replacement');
			// Buffered until registration is acknowledged, so the consumer needs no timer.
			changes.fire({ added: [session] });
		},
		remove: removeSession,
		revokeNext() { revokeDuringCreation = true; },
		restore() {
			session = removed;
			changes.fire({ added: [session] });
		}
	};
};
