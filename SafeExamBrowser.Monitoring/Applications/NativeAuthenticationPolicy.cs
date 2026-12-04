/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using SafeExamBrowser.Logging.Contracts;
using SafeExamBrowser.Settings.Applications;
using SafeExamBrowser.WindowsApi.Contracts;

namespace SafeExamBrowser.Monitoring.Applications
{
	/// <summary>
	/// Decides whether a window belongs to an approved native Windows authentication flow (Windows Hello, passkeys, WAM, ...). The decision
	/// fails closed: a window is only permitted if <em>all</em> of the following hold, and every denial of a candidate is logged with its reason.
	/// <list type="number">
	/// <item>The corresponding feature has been enabled explicitly in the configuration.</item>
	/// <item>The process matches a documented component by name and original name.</item>
	/// <item>The executable is located in the expected, protected system location.</item>
	/// <item>The Authenticode signature of the executable is verified by the operating system and issued to Microsoft.</item>
	/// <item>The window is owned by SEB or by the approved process itself, never by any other process.</item>
	/// <item>The flow has been started from within SEB (SEB lost the focus only moments ago) and has not exceeded its maximum duration.</item>
	/// </list>
	/// Nothing but names, identifiers and class names is logged, i.e. neither credentials, tokens, biometric data nor window titles.
	/// </summary>
	internal class NativeAuthenticationPolicy
	{
		internal static readonly TimeSpan DefaultContextLifetime = TimeSpan.FromSeconds(30);
		internal static readonly TimeSpan DefaultFlowTimeout = TimeSpan.FromMinutes(5);

		private readonly Func<DateTime> clock;
		private readonly HashSet<IntPtr> flowWindows;
		private readonly ILogger logger;
		private readonly INativeMethods nativeMethods;
		private readonly Func<int> ownProcessId;
		private readonly NativeAuthenticationSettings settings;
		private readonly string systemRoot;
		private readonly IAuthenticodeVerifier verifier;

		private DateTime? flowStarted;
		private DateTime? leftOwnWindowAt;
		private bool ownWindowForeground;

		internal TimeSpan ContextLifetime { get; set; } = DefaultContextLifetime;
		internal TimeSpan FlowTimeout { get; set; } = DefaultFlowTimeout;

		/// <summary>
		/// Indicates whether an approved authentication flow is currently active.
		/// </summary>
		internal bool IsFlowActive
		{
			get { lock (flowWindows) { return flowStarted.HasValue; } }
		}

		internal NativeAuthenticationPolicy(
			ILogger logger,
			INativeMethods nativeMethods,
			IAuthenticodeVerifier verifier,
			NativeAuthenticationSettings settings,
			Func<DateTime> clock = default,
			Func<int> ownProcessId = default,
			string systemRoot = default)
		{
			this.clock = clock ?? (() => DateTime.UtcNow);
			this.flowWindows = new HashSet<IntPtr>();
			this.logger = logger;
			this.nativeMethods = nativeMethods;
			this.ownProcessId = ownProcessId ?? new Func<int>(GetOwnProcessId);
			this.settings = settings ?? new NativeAuthenticationSettings();
			this.systemRoot = systemRoot ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);
			this.verifier = verifier;
		}

		/// <summary>
		/// Informs the policy about a change of the foreground window, which is required to establish whether an authentication flow has
		/// been started from within SEB.
		/// </summary>
		internal void NotifyForegroundChanged(bool belongsToSafeExamBrowser)
		{
			lock (flowWindows)
			{
				if (belongsToSafeExamBrowser)
				{
					ownWindowForeground = true;
				}
				else if (ownWindowForeground)
				{
					ownWindowForeground = false;
					leftOwnWindowAt = clock();
				}
			}
		}

		/// <summary>
		/// Determines whether the specified window of the specified process is part of an approved native authentication flow. Returns
		/// <c>false</c> without logging if the process is not a candidate at all (i.e. no enabled component matches its name).
		/// </summary>
		internal bool IsAllowed(IProcess process, IntPtr window)
		{
			var component = Candidate(process);

			if (component == default)
			{
				return false;
			}

			if (component.OriginalName != default && !string.Equals(process.OriginalName, component.OriginalName, StringComparison.OrdinalIgnoreCase))
			{
				return Deny(process, window, $"original name '{process.OriginalName ?? "n/a"}' does not match");
			}

			if (!IsInTrustedLocation(component, process.Path))
			{
				return Deny(process, window, $"location '{process.Path ?? "n/a"}' is not trusted");
			}

			var signature = verifier.Verify(process.Path);

			if (!signature.IsTrusted)
			{
				return Deny(process, window, $"Authenticode verification failed ({signature.Status})");
			}

			if (!IsRequiredPublisher(signature.SignerSubject))
			{
				return Deny(process, window, "signer is not the required publisher");
			}

			if (!HasValidRelationship(process, window, out var relationship))
			{
				return Deny(process, window, relationship);
			}

			return TryApprove(process, window, component);
		}

		/// <summary>
		/// To be called periodically. Detects the end of an approved authentication flow (i.e. all of its windows have been closed or hidden)
		/// and restores the focus to SEB if configured. Returns <c>true</c> if a flow has ended.
		/// </summary>
		internal bool Update()
		{
			lock (flowWindows)
			{
				if (!flowStarted.HasValue)
				{
					return false;
				}

				foreach (var window in flowWindows.ToList())
				{
					if (!IsStillOpen(window))
					{
						flowWindows.Remove(window);
					}
				}

				if (flowWindows.Any())
				{
					return false;
				}

				var duration = clock() - flowStarted.Value;

				flowStarted = default;
				logger.Info($"Native authentication flow has ended after {duration.TotalSeconds:0.#}s.");

				if (settings.RestoreFocus)
				{
					TryRestoreFocus();
				}

				return true;
			}
		}

		private NativeAuthenticationComponent Candidate(IProcess process)
		{
			if (!settings.IsAnyAllowed || string.IsNullOrWhiteSpace(process?.Name))
			{
				return default;
			}

			return NativeAuthenticationComponent.Known.FirstOrDefault(c =>
				string.Equals(c.ExecutableName, process.Name, StringComparison.OrdinalIgnoreCase) && c.Features.Any(IsEnabled));
		}

		private bool Deny(IProcess process, IntPtr window, string reason)
		{
			logger.Warn($"Denied window {Describe(window)} of process {process}, which resembles a native authentication component, because {reason}!");

			return false;
		}

		private string Describe(IntPtr window)
		{
			var className = default(string);

			try
			{
				className = nativeMethods.GetWindowClassName(window);
			}
			catch
			{
			}

			return $"[class: '{(string.IsNullOrEmpty(className) ? "n/a" : className)}', handle: {window}]";
		}

		private static int GetOwnProcessId()
		{
			using (var process = System.Diagnostics.Process.GetCurrentProcess())
			{
				return process.Id;
			}
		}

		private bool HasValidRelationship(IProcess process, IntPtr window, out string reason)
		{
			reason = default;

			if (Convert.ToInt32(nativeMethods.GetProcessIdFor(window)) != process.Id)
			{
				reason = "the window does not belong to the verified process";

				return false;
			}

			var owner = nativeMethods.GetOwnerWindow(window);

			if (owner != IntPtr.Zero)
			{
				var ownerProcessId = Convert.ToInt32(nativeMethods.GetProcessIdFor(owner));

				if (ownerProcessId != process.Id && ownerProcessId != ownProcessId())
				{
					reason = $"the window is owned by an unrelated process (ID = {ownerProcessId})";

					return false;
				}
			}

			return true;
		}

		/// <summary>
		/// Checks whether one of the relative distinguished names of the subject is exactly the required organization, e.g.
		/// <c>CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond</c>. Mere containment of the text is not sufficient.
		/// </summary>
		internal static bool IsRequiredPublisher(string subject)
		{
			if (string.IsNullOrWhiteSpace(subject))
			{
				return false;
			}

			return subject.Split(',').Select(part => part.Trim()).Any(part =>
				part.StartsWith("O=", StringComparison.OrdinalIgnoreCase)
				&& string.Equals(part.Substring(2).Trim(), NativeAuthenticationComponent.REQUIRED_PUBLISHER, StringComparison.OrdinalIgnoreCase));
		}

		private bool IsEnabled(NativeAuthenticationFeature feature)
		{
			switch (feature)
			{
				case NativeAuthenticationFeature.CredentialUi:
					return settings.AllowCredentialUi;
				case NativeAuthenticationFeature.SecurityKeyUi:
					return settings.AllowSecurityKeyUi;
				case NativeAuthenticationFeature.WebAccountManager:
					return settings.AllowWebAccountManager;
				case NativeAuthenticationFeature.WebAuthn:
					return settings.AllowWebAuthn;
				case NativeAuthenticationFeature.WindowsHello:
					return settings.AllowWindowsHello;
				default:
					return false;
			}
		}

		private bool IsInTrustedLocation(NativeAuthenticationComponent component, string path)
		{
			try
			{
				if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(systemRoot))
				{
					return false;
				}

				var fullPath = Path.GetFullPath(path);
				var directory = Path.GetDirectoryName(fullPath);
				var expected = Path.GetFullPath(Path.Combine(systemRoot, component.RelativeDirectory));

				if (!string.Equals(Path.GetFileName(fullPath), component.ExecutableName, StringComparison.OrdinalIgnoreCase) || directory == default)
				{
					return false;
				}

				if (component.LeafDirectoryPrefix == default)
				{
					return string.Equals(directory, expected, StringComparison.OrdinalIgnoreCase);
				}

				var parent = Path.GetDirectoryName(directory);
				var leaf = Path.GetFileName(directory);

				return string.Equals(parent, expected, StringComparison.OrdinalIgnoreCase)
					&& leaf.StartsWith(component.LeafDirectoryPrefix, StringComparison.OrdinalIgnoreCase);
			}
			catch (Exception e)
			{
				logger.Debug($"Failed to validate location '{path}': {e.Message}");

				return false;
			}
		}

		private bool IsStillOpen(IntPtr window)
		{
			try
			{
				return nativeMethods.IsExistingWindow(window) && nativeMethods.GetWindowStyle(window).IsVisible;
			}
			catch (Exception e)
			{
				logger.Debug($"Failed to query window {window}: {e.Message}");

				return false;
			}
		}

		private bool TryApprove(IProcess process, IntPtr window, NativeAuthenticationComponent component)
		{
			lock (flowWindows)
			{
				var now = clock();

				if (flowStarted.HasValue)
				{
					if (now - flowStarted.Value > FlowTimeout)
					{
						return Deny(process, window, $"the authentication flow exceeded its maximum duration of {FlowTimeout.TotalSeconds:0}s");
					}
				}
				else
				{
					var startedInside = ownWindowForeground || (leftOwnWindowAt.HasValue && now - leftOwnWindowAt.Value <= ContextLifetime);

					if (!startedInside)
					{
						return Deny(process, window, "the authentication was not started from within SEB");
					}

					flowStarted = now;
					logger.Info($"Native authentication flow started [{string.Join(", ", component.Features.Where(IsEnabled))}].");
				}

				if (flowWindows.Add(window))
				{
					logger.Info($"Allowed window {Describe(window)} of process {process} as part of the native authentication flow.");
				}

				return true;
			}
		}

		private void TryRestoreFocus()
		{
			try
			{
				var ownId = ownProcessId();

				foreach (var handle in nativeMethods.GetAllWindows())
				{
					if (Convert.ToInt32(nativeMethods.GetProcessIdFor(handle)) != ownId)
					{
						continue;
					}

					var style = nativeMethods.GetWindowStyle(handle);

					if (style.IsVisible && !style.IsTopmost && !style.IsDisabled && !style.IsNotActivatable && !nativeMethods.IsMinimizedWindow(handle))
					{
						nativeMethods.ActivateWindow(handle);
						logger.Info($"Returned focus to SEB window {Describe(handle)}.");

						return;
					}
				}

				logger.Warn("Could not return focus to SEB after the native authentication flow as no suitable window was found!");
			}
			catch (Exception e)
			{
				logger.Error("Failed to return focus to SEB after the native authentication flow!", e);
			}
		}
	}
}
