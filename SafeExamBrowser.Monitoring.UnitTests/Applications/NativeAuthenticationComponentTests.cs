/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SafeExamBrowser.Monitoring.Applications;
using SafeExamBrowser.Settings.Applications;

namespace SafeExamBrowser.Monitoring.UnitTests.Applications
{
	[TestClass]
	public class NativeAuthenticationComponentTests
	{
		[TestMethod]
		public void CatalogMustOnlyContainSafeEntries()
		{
			foreach (var component in NativeAuthenticationComponent.Known)
			{
				Assert.IsFalse(string.IsNullOrWhiteSpace(component.ExecutableName));
				Assert.IsTrue(component.ExecutableName.EndsWith(".exe"));
				Assert.IsFalse(component.ExecutableName.Contains("\\"));
				Assert.IsFalse(string.IsNullOrWhiteSpace(component.RelativeDirectory));
				Assert.IsTrue(component.Features.Any());
			}
		}

		[TestMethod]
		public void CatalogMustNeverContainShellsOrGeneralPurposeProcesses()
		{
			var forbidden = new[] { "explorer.exe", "taskmgr.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "conhost.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regedit.exe", "mmc.exe" };

			foreach (var component in NativeAuthenticationComponent.Known)
			{
				Assert.IsFalse(forbidden.Contains(component.ExecutableName.ToLowerInvariant()), component.ExecutableName);
			}
		}

		[TestMethod]
		public void CredentialBrokerMustRequireOriginalNameAndSystemDirectory()
		{
			var broker = NativeAuthenticationComponent.Known.Single(c => c.ExecutableName == "CredentialUIBroker.exe");

			Assert.IsNotNull(broker.OriginalName);
			Assert.AreEqual("System32", broker.RelativeDirectory);
			Assert.IsNull(broker.LeafDirectoryPrefix);
		}

		[TestMethod]
		public void EveryFeatureMustBeCoveredByAComponent()
		{
			foreach (NativeAuthenticationFeature feature in System.Enum.GetValues(typeof(NativeAuthenticationFeature)))
			{
				Assert.IsTrue(NativeAuthenticationComponent.Known.Any(c => c.Features.Contains(feature)), feature.ToString());
			}
		}

		[TestMethod]
		public void SettingsMustBeRestrictiveByDefault()
		{
			var settings = new NativeAuthenticationSettings();

			Assert.IsFalse(settings.AllowCredentialUi);
			Assert.IsFalse(settings.AllowSecurityKeyUi);
			Assert.IsFalse(settings.AllowWebAccountManager);
			Assert.IsFalse(settings.AllowWebAuthn);
			Assert.IsFalse(settings.AllowWindowsHello);
			Assert.IsFalse(settings.IsAnyAllowed);
			Assert.IsTrue(settings.RestoreFocus);
			Assert.IsFalse(new ApplicationSettings().NativeAuthentication.IsAnyAllowed);
		}

		[TestMethod]
		public void SettingsMustReportAnyAllowedForEachSwitch()
		{
			Assert.IsTrue(new NativeAuthenticationSettings { AllowCredentialUi = true }.IsAnyAllowed);
			Assert.IsTrue(new NativeAuthenticationSettings { AllowSecurityKeyUi = true }.IsAnyAllowed);
			Assert.IsTrue(new NativeAuthenticationSettings { AllowWebAccountManager = true }.IsAnyAllowed);
			Assert.IsTrue(new NativeAuthenticationSettings { AllowWebAuthn = true }.IsAnyAllowed);
			Assert.IsTrue(new NativeAuthenticationSettings { AllowWindowsHello = true }.IsAnyAllowed);
			Assert.IsFalse(new NativeAuthenticationSettings { RestoreFocus = true }.IsAnyAllowed);
		}
	}
}
