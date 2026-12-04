/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

using Microsoft.VisualStudio.TestTools.UnitTesting;
using SafeExamBrowser.WindowsApi.Contracts;

namespace SafeExamBrowser.WindowsApi.UnitTests
{
	[TestClass]
	public class AuthenticodeResultTests
	{
		[TestMethod]
		public void OnlyTrustedStatusMustBeTrusted()
		{
			Assert.IsTrue(new AuthenticodeResult(AuthenticodeStatus.Trusted).IsTrusted);
			Assert.IsFalse(new AuthenticodeResult(AuthenticodeStatus.Error).IsTrusted);
			Assert.IsFalse(new AuthenticodeResult(AuthenticodeStatus.FileUnavailable).IsTrusted);
			Assert.IsFalse(new AuthenticodeResult(AuthenticodeStatus.Invalid).IsTrusted);
			Assert.IsFalse(new AuthenticodeResult(AuthenticodeStatus.NotSigned).IsTrusted);
		}

		[TestMethod]
		public void MustNormalizeThumbprintToLowerCase()
		{
			var result = new AuthenticodeResult(AuthenticodeStatus.Trusted, true, "CN=Test", "ABCDEF0123");

			Assert.AreEqual("abcdef0123", result.SignerThumbprint);
			Assert.IsTrue(result.IsCatalogSigned);
			Assert.AreEqual("CN=Test", result.SignerSubject);
		}

		[TestMethod]
		public void MustDescribeResult()
		{
			Assert.AreEqual("NotSigned", new AuthenticodeResult(AuthenticodeStatus.NotSigned).ToString());
			Assert.AreEqual("Trusted (catalog), signer: CN=Test", new AuthenticodeResult(AuthenticodeStatus.Trusted, true, "CN=Test").ToString());
		}
	}
}
