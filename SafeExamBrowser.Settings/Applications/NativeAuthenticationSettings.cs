/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

using System;

namespace SafeExamBrowser.Settings.Applications
{
	/// <summary>
	/// Defines which native Windows authentication interfaces (e.g. Windows Hello or passkey dialogs) may be shown during a session. Every
	/// exception is independent and disabled by default, i.e. the kiosk restrictions remain fully in place until explicitly relaxed.
	/// </summary>
	[Serializable]
	public class NativeAuthenticationSettings
	{
		/// <summary>
		/// Determines whether SEB brings itself back to the foreground once an approved authentication flow has ended.
		/// </summary>
		public bool RestoreFocus { get; set; }

		/// <summary>
		/// Determines whether the Windows Hello authentication UI (PIN, biometrics where supported) may be shown.
		/// </summary>
		public bool AllowWindowsHello { get; set; }

		/// <summary>
		/// Determines whether browser-triggered WebAuthn / FIDO2 flows (passkeys, security keys) may show their native Windows UI.
		/// </summary>
		public bool AllowWebAuthn { get; set; }

		/// <summary>
		/// Determines whether the Windows credential dialogs / broker UI may be shown.
		/// </summary>
		public bool AllowCredentialUi { get; set; }

		/// <summary>
		/// Determines whether the UI of the Windows Web Account Manager (WAM) may be shown.
		/// </summary>
		public bool AllowWebAccountManager { get; set; }

		/// <summary>
		/// Determines whether hardware security-key prompts may be shown. Note that Windows hosts these prompts in the credential UI, so they
		/// cannot always be told apart from other credential dialogs.
		/// </summary>
		public bool AllowSecurityKeyUi { get; set; }

		/// <summary>
		/// Indicates whether at least one native authentication interface is permitted.
		/// </summary>
		public bool IsAnyAllowed
		{
			get
			{
				return AllowWindowsHello || AllowWebAuthn || AllowCredentialUi || AllowWebAccountManager || AllowSecurityKeyUi;
			}
		}

		public NativeAuthenticationSettings()
		{
			// All exceptions are disabled by default; restoring the focus only ever takes effect after an approved flow.
			RestoreFocus = true;
		}
	}
}
