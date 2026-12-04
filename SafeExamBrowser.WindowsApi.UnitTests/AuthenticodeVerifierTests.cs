/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Moq;
using SafeExamBrowser.Logging.Contracts;
using SafeExamBrowser.WindowsApi.Contracts;

namespace SafeExamBrowser.WindowsApi.UnitTests
{
	/// <summary>
	/// These tests exercise the real <c>WinVerifyTrust</c> API and therefore require Windows. They rely on <c>cmd.exe</c>, which is signed by
	/// Microsoft on every supported Windows version (via catalog or embedded signature).
	/// </summary>
	[TestClass]
	public class AuthenticodeVerifierTests
	{
		private string cmdPath;
		private Mock<ILogger> logger;
		private AuthenticodeVerifier sut;
		private string tempDirectory;

		[TestInitialize]
		public void Initialize()
		{
			cmdPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe");
			logger = new Mock<ILogger>();
			sut = new AuthenticodeVerifier(logger.Object);
			tempDirectory = Path.Combine(Path.GetTempPath(), $"seb-authenticode-{Guid.NewGuid():N}");

			Directory.CreateDirectory(tempDirectory);
		}

		[TestCleanup]
		public void Cleanup()
		{
			try
			{
				Directory.Delete(tempDirectory, true);
			}
			catch
			{
			}
		}

		[TestMethod]
		public void MustReportMissingFilesAsUnavailable()
		{
			Assert.AreEqual(AuthenticodeStatus.FileUnavailable, sut.Verify(null).Status);
			Assert.AreEqual(AuthenticodeStatus.FileUnavailable, sut.Verify(string.Empty).Status);
			Assert.AreEqual(AuthenticodeStatus.FileUnavailable, sut.Verify("   ").Status);
			Assert.AreEqual(AuthenticodeStatus.FileUnavailable, sut.Verify(Path.Combine(tempDirectory, "missing.exe")).Status);
		}

		[TestMethod]
		public void MustTrustGenuineWindowsBinary()
		{
			var result = sut.Verify(cmdPath);

			Assert.IsTrue(result.IsTrusted, result.ToString());
			Assert.AreEqual(AuthenticodeStatus.Trusted, result.Status);
		}

		[TestMethod]
		public void MustProvideMicrosoftAsSignerOfGenuineWindowsBinary()
		{
			var result = sut.Verify(cmdPath);

			Assert.IsTrue(result.IsTrusted, result.ToString());
			Assert.IsNotNull(result.SignerSubject, "The signer could not be determined: " + result);
			Assert.IsTrue(result.SignerSubject.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0, result.SignerSubject);
			Assert.IsFalse(string.IsNullOrWhiteSpace(result.SignerThumbprint));
		}

		[TestMethod]
		public void MustNotTrustUnsignedFile()
		{
			var path = Path.Combine(tempDirectory, "unsigned.exe");

			File.WriteAllText(path, "this is not a portable executable");

			var result = sut.Verify(path);

			Assert.IsFalse(result.IsTrusted);
			Assert.AreNotEqual(AuthenticodeStatus.Trusted, result.Status);
			Assert.IsNull(result.SignerSubject);
		}

		[TestMethod]
		public void MustNotTrustTamperedBinary()
		{
			var path = Path.Combine(tempDirectory, "tampered.exe");

			File.Copy(cmdPath, path);
			Tamper(path);

			var result = sut.Verify(path);

			Assert.IsFalse(result.IsTrusted, result.ToString());
		}

		[TestMethod]
		public void MustNotTrustSignatureBlobCopiedIntoOtherBinary()
		{
			var donor = Path.Combine(tempDirectory, "donor.exe");
			var path = Path.Combine(tempDirectory, "spoofed.exe");

			File.Copy(cmdPath, donor);
			File.Copy(cmdPath, path);
			Tamper(path);

			// A tampered file must not inherit the trust of the genuine file it has been derived from, regardless of any signature data
			// which may still be attached to it. This is what X509Certificate.CreateFromSignedFile alone would not detect.
			Assert.IsTrue(sut.Verify(donor).IsTrusted);
			Assert.IsFalse(sut.Verify(path).IsTrusted);
		}

		[TestMethod]
		public void TrustMustNotDependOnFileName()
		{
			var path = Path.Combine(tempDirectory, "CredentialUIBroker.exe");

			File.Copy(cmdPath, path);

			// The signature binds content, not names: a genuine but unrelated Microsoft binary under a spoofed name remains trusted by the
			// operating system. Rejecting it is the task of the policy (original name and location), which is why Authenticode verification
			// is only one of several required conditions.
			Assert.IsTrue(sut.Verify(path).IsTrusted);
		}

		[TestMethod]
		public void MustCacheResultsOnlyForUnchangedFiles()
		{
			var path = Path.Combine(tempDirectory, "cached.exe");

			File.Copy(cmdPath, path);

			var first = sut.Verify(path);
			var second = sut.Verify(path);

			Assert.IsTrue(first.IsTrusted);
			Assert.AreSame(first, second);

			Tamper(path);
			File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddMinutes(1));

			var third = sut.Verify(path);

			Assert.IsFalse(third.IsTrusted);
			Assert.AreNotSame(first, third);
		}

		[TestMethod]
		public void MustNeverThrow()
		{
			Assert.IsNotNull(sut.Verify(new string('x', 5000)));
			Assert.IsNotNull(sut.Verify(tempDirectory));
		}

		[TestMethod]
		public void MustReportLockedFileWithoutThrowing()
		{
			var path = Path.Combine(tempDirectory, "locked.exe");

			File.Copy(cmdPath, path);

			using (var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
			{
				var result = sut.Verify(path);

				Assert.IsFalse(result.IsTrusted);
				Assert.AreEqual(AuthenticodeStatus.FileUnavailable, result.Status);
			}
		}

		private static void Tamper(string path)
		{
			var data = File.ReadAllBytes(path);
			var position = data.Length / 2;

			data[position] ^= 0xFF;
			File.WriteAllBytes(path, data);
		}
	}
}
