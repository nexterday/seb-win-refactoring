/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

using System;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Moq;
using SafeExamBrowser.Logging.Contracts;
using SafeExamBrowser.Monitoring.Applications;
using SafeExamBrowser.Settings.Applications;
using SafeExamBrowser.WindowsApi.Contracts;

namespace SafeExamBrowser.Monitoring.UnitTests.Applications
{
	[TestClass]
	public class NativeAuthenticationPolicyTests
	{
		private const int OWN_PROCESS_ID = 100;
		private const int PROCESS_ID = 4711;
		private const string BROKER_PATH = @"C:\Windows\System32\CredentialUIBroker.exe";
		private const string WAM_PATH = @"C:\Windows\SystemApps\Microsoft.AAD.BrokerPlugin_1000.19580.1000.0_neutral_neutral_cw5n1h2txyewy\Microsoft.AAD.BrokerPlugin.exe";
		private const string MICROSOFT = "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";

		private static readonly IntPtr Window = new IntPtr(1234);
		private static readonly IntPtr SebWindow = new IntPtr(5678);

		private DateTime now;
		private Mock<ILogger> logger;
		private Mock<INativeMethods> nativeMethods;
		private Mock<IProcess> process;
		private NativeAuthenticationSettings settings;
		private NativeAuthenticationPolicy sut;
		private Mock<IAuthenticodeVerifier> verifier;

		[TestInitialize]
		public void Initialize()
		{
			now = new DateTime(2026, 12, 4, 10, 0, 0, DateTimeKind.Utc);
			logger = new Mock<ILogger>();
			nativeMethods = new Mock<INativeMethods>();
			process = CreateProcess("CredentialUIBroker.exe", "CredentialUIBroker.exe", BROKER_PATH, PROCESS_ID);
			settings = new NativeAuthenticationSettings();
			verifier = new Mock<IAuthenticodeVerifier>();

			verifier.Setup(v => v.Verify(It.IsAny<string>())).Returns(new AuthenticodeResult(AuthenticodeStatus.Trusted, true, MICROSOFT, "ABCDEF"));
			nativeMethods.Setup(n => n.GetProcessIdFor(Window)).Returns((uint) PROCESS_ID);
			nativeMethods.Setup(n => n.GetProcessIdFor(SebWindow)).Returns((uint) OWN_PROCESS_ID);
			nativeMethods.Setup(n => n.GetOwnerWindow(It.IsAny<IntPtr>())).Returns(IntPtr.Zero);
			nativeMethods.Setup(n => n.IsExistingWindow(It.IsAny<IntPtr>())).Returns(true);
			nativeMethods.Setup(n => n.GetWindowStyle(It.IsAny<IntPtr>())).Returns(CreateStyle(visible: true).Object);

			sut = CreateSut();
			sut.NotifyForegroundChanged(true);
		}

		[TestMethod]
		public void DefaultSettingsMustDenyEverything()
		{
			settings = new NativeAuthenticationSettings();
			sut = CreateSut();
			sut.NotifyForegroundChanged(true);

			Assert.IsFalse(settings.IsAnyAllowed);
			Assert.IsFalse(sut.IsAllowed(process.Object, Window));
			verifier.Verify(v => v.Verify(It.IsAny<string>()), Times.Never);
		}

		[TestMethod]
		public void MustAllowCredentialBrokerForEachOfItsFeaturesIndependently()
		{
			foreach (var configure in new Action<NativeAuthenticationSettings>[]
			{
				s => s.AllowWindowsHello = true,
				s => s.AllowWebAuthn = true,
				s => s.AllowCredentialUi = true,
				s => s.AllowSecurityKeyUi = true
			})
			{
				settings = new NativeAuthenticationSettings();
				configure(settings);
				sut = CreateSut();
				sut.NotifyForegroundChanged(true);

				Assert.IsTrue(sut.IsAllowed(process.Object, Window));
			}
		}

		[TestMethod]
		public void WebAccountManagerAloneMustNotAllowCredentialBroker()
		{
			settings.AllowWebAccountManager = true;
			sut = CreateSut();
			sut.NotifyForegroundChanged(true);

			Assert.IsFalse(sut.IsAllowed(process.Object, Window));
			verifier.Verify(v => v.Verify(It.IsAny<string>()), Times.Never);
		}

		[TestMethod]
		public void CredentialFeaturesMustNotAllowWebAccountManager()
		{
			settings.AllowWindowsHello = true;
			settings.AllowWebAuthn = true;
			settings.AllowCredentialUi = true;
			settings.AllowSecurityKeyUi = true;
			sut = CreateSut();
			sut.NotifyForegroundChanged(true);

			var wam = CreateProcess("Microsoft.AAD.BrokerPlugin.exe", "Microsoft.AAD.BrokerPlugin.exe", WAM_PATH, PROCESS_ID);

			Assert.IsFalse(sut.IsAllowed(wam.Object, Window));
		}

		[TestMethod]
		public void MustAllowWebAccountManagerWhenEnabled()
		{
			settings.AllowWebAccountManager = true;
			sut = CreateSut();
			sut.NotifyForegroundChanged(true);

			var wam = CreateProcess("Microsoft.AAD.BrokerPlugin.exe", "Microsoft.AAD.BrokerPlugin.exe", WAM_PATH, PROCESS_ID);

			Assert.IsTrue(sut.IsAllowed(wam.Object, Window));
		}

		[TestMethod]
		public void MustNotAllowWebAccountManagerOutsideSystemApps()
		{
			settings.AllowWebAccountManager = true;
			sut = CreateSut();
			sut.NotifyForegroundChanged(true);

			var wam = CreateProcess("Microsoft.AAD.BrokerPlugin.exe", "Microsoft.AAD.BrokerPlugin.exe", @"C:\Users\student\Microsoft.AAD.BrokerPlugin.exe", PROCESS_ID);
			var wrongLeaf = CreateProcess("Microsoft.AAD.BrokerPlugin.exe", "Microsoft.AAD.BrokerPlugin.exe", @"C:\Windows\SystemApps\Evil\Microsoft.AAD.BrokerPlugin.exe", PROCESS_ID);
			var tooDeep = CreateProcess("Microsoft.AAD.BrokerPlugin.exe", "Microsoft.AAD.BrokerPlugin.exe", @"C:\Windows\SystemApps\Microsoft.AAD.BrokerPlugin_1\x\Microsoft.AAD.BrokerPlugin.exe", PROCESS_ID);

			Assert.IsFalse(sut.IsAllowed(wam.Object, Window));
			Assert.IsFalse(sut.IsAllowed(wrongLeaf.Object, Window));
			Assert.IsFalse(sut.IsAllowed(tooDeep.Object, Window));
		}

		[TestMethod]
		public void MustNotAllowRenamedExecutableWithDifferentOriginalName()
		{
			// Scenario of issue #1518: a student renames another application (e.g. Firefox) to CredentialUIBroker.exe
			EnableAll();

			var renamed = CreateProcess("CredentialUIBroker.exe", "firefox.exe", BROKER_PATH, PROCESS_ID);
			var withoutOriginalName = CreateProcess("CredentialUIBroker.exe", null, BROKER_PATH, PROCESS_ID);

			Assert.IsFalse(sut.IsAllowed(renamed.Object, Window));
			Assert.IsFalse(sut.IsAllowed(withoutOriginalName.Object, Window));
			verifier.Verify(v => v.Verify(It.IsAny<string>()), Times.Never);
		}

		[TestMethod]
		public void MustNotAllowCorrectNameInUntrustedLocation()
		{
			EnableAll();

			foreach (var path in new[]
			{
				@"C:\Users\student\Desktop\CredentialUIBroker.exe",
				@"C:\Windows\Temp\CredentialUIBroker.exe",
				@"C:\Windows\System32Evil\CredentialUIBroker.exe",
				@"C:\Windows\System32\Sub\CredentialUIBroker.exe",
				@"C:\Windows\System32\..\Temp\CredentialUIBroker.exe",
				@"D:\Windows\System32\CredentialUIBroker.exe",
				@"C:\Windows\System32\Other.exe",
				string.Empty,
				null
			})
			{
				var spoofed = CreateProcess("CredentialUIBroker.exe", "CredentialUIBroker.exe", path, PROCESS_ID);

				Assert.IsFalse(sut.IsAllowed(spoofed.Object, Window), path ?? "null");
			}

			verifier.Verify(v => v.Verify(It.IsAny<string>()), Times.Never);
		}

		[TestMethod]
		public void MustAcceptLocationRegardlessOfCase()
		{
			EnableAll();

			var upper = CreateProcess("credentialuibroker.EXE", "CREDENTIALUIBROKER.EXE", @"c:\WINDOWS\system32\credentialuibroker.exe", PROCESS_ID);

			Assert.IsTrue(sut.IsAllowed(upper.Object, Window));
		}

		[TestMethod]
		public void MustNotAllowUnverifiedSignatures()
		{
			EnableAll();

			foreach (var status in new[] { AuthenticodeStatus.Error, AuthenticodeStatus.FileUnavailable, AuthenticodeStatus.Invalid, AuthenticodeStatus.NotSigned })
			{
				verifier.Setup(v => v.Verify(BROKER_PATH)).Returns(new AuthenticodeResult(status, false, MICROSOFT, "ABCDEF"));

				Assert.IsFalse(sut.IsAllowed(process.Object, Window), status.ToString());
			}
		}

		[TestMethod]
		public void MustVerifySignatureOfTheActualProcessImage()
		{
			EnableAll();

			Assert.IsTrue(sut.IsAllowed(process.Object, Window));
			verifier.Verify(v => v.Verify(BROKER_PATH), Times.Once);
		}

		[TestMethod]
		public void MustNotAllowTrustedSignatureOfOtherPublisher()
		{
			EnableAll();

			var subjects = new[]
			{
				"CN=Mozilla Corporation, O=Mozilla Corporation, C=US",
				"CN=Evil, O=Microsoft Corporation Fake Ltd",
				"CN=\"x, O=Microsoft Corporation\", O=Evil",
				"CN=Microsoft Corporation",
				"O=Microsoft",
				null,
				string.Empty
			};

			foreach (var subject in subjects)
			{
				verifier.Setup(v => v.Verify(BROKER_PATH)).Returns(new AuthenticodeResult(AuthenticodeStatus.Trusted, false, subject, "ABCDEF"));

				Assert.IsFalse(sut.IsAllowed(process.Object, Window), subject ?? "null");
			}
		}

		[TestMethod]
		public void MustNotAllowWindowOfOtherProcess()
		{
			EnableAll();
			nativeMethods.Setup(n => n.GetProcessIdFor(Window)).Returns((uint) (PROCESS_ID + 1));

			Assert.IsFalse(sut.IsAllowed(process.Object, Window));
		}

		[TestMethod]
		public void MustNotAllowWindowOwnedByUnrelatedProcess()
		{
			var owner = new IntPtr(999);

			EnableAll();
			nativeMethods.Setup(n => n.GetOwnerWindow(Window)).Returns(owner);
			nativeMethods.Setup(n => n.GetProcessIdFor(owner)).Returns(31337u);

			Assert.IsFalse(sut.IsAllowed(process.Object, Window));
		}

		[TestMethod]
		public void MustAllowWindowOwnedBySebOrSameProcess()
		{
			var owner = new IntPtr(999);

			EnableAll();
			nativeMethods.Setup(n => n.GetOwnerWindow(Window)).Returns(owner);
			nativeMethods.Setup(n => n.GetProcessIdFor(owner)).Returns((uint) OWN_PROCESS_ID);

			Assert.IsTrue(sut.IsAllowed(process.Object, Window));


			var other = new IntPtr(1235);

			nativeMethods.Setup(n => n.GetProcessIdFor(other)).Returns((uint) PROCESS_ID);
			nativeMethods.Setup(n => n.GetOwnerWindow(other)).Returns(owner);
			nativeMethods.Setup(n => n.GetProcessIdFor(owner)).Returns((uint) PROCESS_ID);

			Assert.IsTrue(sut.IsAllowed(process.Object, other));
		}

		[TestMethod]
		public void RequiredPublisherMustMatchOrganizationExactly()
		{
			Assert.IsTrue(NativeAuthenticationPolicy.IsRequiredPublisher(MICROSOFT));
			Assert.IsTrue(NativeAuthenticationPolicy.IsRequiredPublisher("o=microsoft corporation"));
			Assert.IsTrue(NativeAuthenticationPolicy.IsRequiredPublisher("CN=Microsoft Windows,O=Microsoft Corporation"));
			Assert.IsFalse(NativeAuthenticationPolicy.IsRequiredPublisher("O=Microsoft Corporation Fake"));
			Assert.IsFalse(NativeAuthenticationPolicy.IsRequiredPublisher("OU=Microsoft Corporation"));
			Assert.IsFalse(NativeAuthenticationPolicy.IsRequiredPublisher(null));
		}

		[TestMethod]
		public void MustNotAllowFlowWhichWasNotStartedFromWithinSeb()
		{
			EnableAll();
			sut = CreateSut();

			Assert.IsFalse(sut.IsAllowed(process.Object, Window));

			sut.NotifyForegroundChanged(false);

			Assert.IsFalse(sut.IsAllowed(process.Object, Window));
		}

		[TestMethod]
		public void MustAllowFlowStartedWhileSebWasInForeground()
		{
			EnableAll();

			Assert.IsTrue(sut.IsAllowed(process.Object, Window));
			Assert.IsTrue(sut.IsFlowActive);
		}

		[TestMethod]
		public void MustAllowFlowShortlyAfterSebLostForeground()
		{
			EnableAll();
			sut.NotifyForegroundChanged(false);
			now = now.AddSeconds(5);
			sut.NotifyForegroundChanged(false);

			Assert.IsTrue(sut.IsAllowed(process.Object, Window));
		}

		[TestMethod]
		public void MustNotAllowFlowLongAfterSebLostForeground()
		{
			EnableAll();
			sut.NotifyForegroundChanged(false);
			now = now.Add(NativeAuthenticationPolicy.DefaultContextLifetime).AddSeconds(1);
			sut.NotifyForegroundChanged(false);

			Assert.IsFalse(sut.IsAllowed(process.Object, Window));
		}

		[TestMethod]
		public void MustDenyWindowsOnceFlowExceededMaximumDuration()
		{
			EnableAll();

			Assert.IsTrue(sut.IsAllowed(process.Object, Window));

			now = now.Add(NativeAuthenticationPolicy.DefaultFlowTimeout).AddSeconds(1);

			Assert.IsFalse(sut.IsAllowed(process.Object, new IntPtr(2222)));
			Assert.IsFalse(sut.IsAllowed(process.Object, Window));
		}

		[TestMethod]
		public void MustNeverVerifyOrAllowUnrelatedProcesses()
		{
			EnableAll();

			foreach (var name in new[] { "explorer.exe", "cmd.exe", "taskmgr.exe", "powershell.exe", "firefox.exe", "CredentialUIBroker.exe.exe", "xCredentialUIBroker.exe" })
			{
				var unrelated = CreateProcess(name, name, @"C:\Windows\System32\" + name, PROCESS_ID);

				Assert.IsFalse(sut.IsAllowed(unrelated.Object, Window), name);
			}

			verifier.Verify(v => v.Verify(It.IsAny<string>()), Times.Never);
		}

		[TestMethod]
		public void MustNotCrashOnMissingProcessInformation()
		{
			EnableAll();

			Assert.IsFalse(sut.IsAllowed(null, Window));
			Assert.IsFalse(sut.IsAllowed(CreateProcess(null, null, null, PROCESS_ID).Object, Window));
		}

		[TestMethod]
		public void MustLogDenialsButNeverWindowTitles()
		{
			EnableAll();

			var renamed = CreateProcess("CredentialUIBroker.exe", "firefox.exe", BROKER_PATH, PROCESS_ID);

			sut.IsAllowed(renamed.Object, Window);
			sut.IsAllowed(process.Object, Window);

			logger.Verify(l => l.Warn(It.IsAny<string>()), Times.Once);
			logger.Verify(l => l.Info(It.IsAny<string>()), Times.AtLeastOnce);
			nativeMethods.Verify(n => n.GetWindowTitle(It.IsAny<IntPtr>()), Times.Never);
		}

		[TestMethod]
		public void UpdateMustDoNothingWithoutActiveFlow()
		{
			EnableAll();

			Assert.IsFalse(sut.Update());
			nativeMethods.Verify(n => n.ActivateWindow(It.IsAny<IntPtr>()), Times.Never);
		}

		[TestMethod]
		public void UpdateMustKeepFlowWhileWindowIsOpen()
		{
			EnableAll();
			sut.IsAllowed(process.Object, Window);

			Assert.IsFalse(sut.Update());
			Assert.IsTrue(sut.IsFlowActive);
			nativeMethods.Verify(n => n.ActivateWindow(It.IsAny<IntPtr>()), Times.Never);
		}

		[TestMethod]
		public void UpdateMustEndFlowAndRestoreFocusWhenWindowIsClosed()
		{
			EnableAll();
			SetupSebWindow();
			sut.IsAllowed(process.Object, Window);
			nativeMethods.Setup(n => n.IsExistingWindow(Window)).Returns(false);

			Assert.IsTrue(sut.Update());
			Assert.IsFalse(sut.IsFlowActive);
			nativeMethods.Verify(n => n.ActivateWindow(SebWindow), Times.Once);
		}

		[TestMethod]
		public void UpdateMustEndFlowWhenWindowIsHidden()
		{
			EnableAll();
			SetupSebWindow();
			sut.IsAllowed(process.Object, Window);
			nativeMethods.Setup(n => n.GetWindowStyle(Window)).Returns(CreateStyle(visible: false).Object);

			Assert.IsTrue(sut.Update());
			nativeMethods.Verify(n => n.ActivateWindow(SebWindow), Times.Once);
		}

		[TestMethod]
		public void UpdateMustNotRestoreFocusIfDisabled()
		{
			EnableAll();
			settings.RestoreFocus = false;
			SetupSebWindow();
			sut.IsAllowed(process.Object, Window);
			nativeMethods.Setup(n => n.IsExistingWindow(Window)).Returns(false);

			Assert.IsTrue(sut.Update());
			nativeMethods.Verify(n => n.ActivateWindow(It.IsAny<IntPtr>()), Times.Never);
		}

		[TestMethod]
		public void RestoreFocusMustOnlyConsiderSuitableWindowsOfSeb()
		{
			var overlay = new IntPtr(11);
			var minimized = new IntPtr(12);
			var foreign = new IntPtr(13);

			EnableAll();
			nativeMethods.Setup(n => n.GetAllWindows()).Returns(new[] { foreign, overlay, minimized, SebWindow });
			nativeMethods.Setup(n => n.GetProcessIdFor(overlay)).Returns((uint) OWN_PROCESS_ID);
			nativeMethods.Setup(n => n.GetProcessIdFor(minimized)).Returns((uint) OWN_PROCESS_ID);
			nativeMethods.Setup(n => n.GetProcessIdFor(foreign)).Returns(31337u);
			nativeMethods.Setup(n => n.GetWindowStyle(overlay)).Returns(CreateStyle(visible: true, topmost: true).Object);
			nativeMethods.Setup(n => n.GetWindowStyle(minimized)).Returns(CreateStyle(visible: true).Object);
			nativeMethods.Setup(n => n.IsMinimizedWindow(minimized)).Returns(true);
			nativeMethods.Setup(n => n.GetWindowStyle(SebWindow)).Returns(CreateStyle(visible: true).Object);

			sut.IsAllowed(process.Object, Window);
			nativeMethods.Setup(n => n.IsExistingWindow(Window)).Returns(false);
			sut.Update();

			nativeMethods.Verify(n => n.ActivateWindow(SebWindow), Times.Once);
			nativeMethods.Verify(n => n.ActivateWindow(overlay), Times.Never);
			nativeMethods.Verify(n => n.ActivateWindow(minimized), Times.Never);
			nativeMethods.Verify(n => n.ActivateWindow(foreign), Times.Never);
		}

		[TestMethod]
		public void RestoreFocusMustWarnIfNoSebWindowIsAvailable()
		{
			EnableAll();
			nativeMethods.Setup(n => n.GetAllWindows()).Returns(new IntPtr[0]);
			sut.IsAllowed(process.Object, Window);
			nativeMethods.Setup(n => n.IsExistingWindow(Window)).Returns(false);

			Assert.IsTrue(sut.Update());
			logger.Verify(l => l.Warn(It.IsAny<string>()), Times.Once);
		}

		[TestMethod]
		public void RestoreFocusMustSurviveNativeFailures()
		{
			EnableAll();
			nativeMethods.Setup(n => n.GetAllWindows()).Throws(new InvalidOperationException());
			sut.IsAllowed(process.Object, Window);
			nativeMethods.Setup(n => n.IsExistingWindow(Window)).Returns(false);

			Assert.IsTrue(sut.Update());
			logger.Verify(l => l.Error(It.IsAny<string>(), It.IsAny<Exception>()), Times.Once);
		}

		[TestMethod]
		public void NewFlowAfterCompletionMustAgainRequireSebContext()
		{
			EnableAll();
			SetupSebWindow();
			sut.IsAllowed(process.Object, Window);
			nativeMethods.Setup(n => n.IsExistingWindow(Window)).Returns(false);
			sut.Update();

			nativeMethods.Setup(n => n.IsExistingWindow(Window)).Returns(true);
			sut.NotifyForegroundChanged(false);
			now = now.Add(NativeAuthenticationPolicy.DefaultContextLifetime).AddMinutes(1);
			sut.NotifyForegroundChanged(false);

			Assert.IsFalse(sut.IsAllowed(process.Object, Window));
		}

		private void EnableAll()
		{
			settings.AllowCredentialUi = true;
			settings.AllowSecurityKeyUi = true;
			settings.AllowWebAccountManager = true;
			settings.AllowWebAuthn = true;
			settings.AllowWindowsHello = true;
			sut = CreateSut();
			sut.NotifyForegroundChanged(true);
		}

		private NativeAuthenticationPolicy CreateSut()
		{
			return new NativeAuthenticationPolicy(logger.Object, nativeMethods.Object, verifier.Object, settings, () => now, () => OWN_PROCESS_ID, @"C:\Windows");
		}

		private void SetupSebWindow()
		{
			nativeMethods.Setup(n => n.GetAllWindows()).Returns(new[] { Window, SebWindow });
			nativeMethods.Setup(n => n.GetWindowStyle(SebWindow)).Returns(CreateStyle(visible: true).Object);
			nativeMethods.Setup(n => n.IsMinimizedWindow(It.IsAny<IntPtr>())).Returns(false);
		}

		private static Mock<IProcess> CreateProcess(string name, string originalName, string path, int id)
		{
			var mock = new Mock<IProcess>();

			mock.SetupGet(p => p.Id).Returns(id);
			mock.SetupGet(p => p.Name).Returns(name);
			mock.SetupGet(p => p.OriginalName).Returns(originalName);
			mock.SetupGet(p => p.Path).Returns(path);

			return mock;
		}

		private static Mock<IWindowStyle> CreateStyle(bool visible, bool topmost = false)
		{
			var style = new Mock<IWindowStyle>();

			style.SetupGet(s => s.IsDisabled).Returns(false);
			style.SetupGet(s => s.IsNotActivatable).Returns(false);
			style.SetupGet(s => s.IsTopmost).Returns(topmost);
			style.SetupGet(s => s.IsVisible).Returns(visible);

			return style;
		}
	}
}
