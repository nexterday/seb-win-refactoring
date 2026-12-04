/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

using Microsoft.VisualStudio.TestTools.UnitTesting;
using SafeExamBrowser.Configuration.ConfigurationData;
using SafeExamBrowser.Configuration.ConfigurationData.DataMapping;
using SafeExamBrowser.Settings;

namespace SafeExamBrowser.Configuration.UnitTests.ConfigurationData.DataMapping
{
	[TestClass]
	public class ApplicationDataMapperTests
	{
		private ApplicationDataMapper sut;
		private AppSettings settings;

		[TestInitialize]
		public void Initialize()
		{
			settings = new AppSettings();
			sut = new ApplicationDataMapper();
		}

		[TestMethod]
		public void MustDisableNativeAuthenticationByDefault()
		{
			var defaults = new DataValues().LoadDefaultSettings().Applications.NativeAuthentication;

			Assert.IsFalse(defaults.AllowCredentialUi);
			Assert.IsFalse(defaults.AllowSecurityKeyUi);
			Assert.IsFalse(defaults.AllowWebAccountManager);
			Assert.IsFalse(defaults.AllowWebAuthn);
			Assert.IsFalse(defaults.AllowWindowsHello);
			Assert.IsFalse(defaults.IsAnyAllowed);
			Assert.IsTrue(defaults.RestoreFocus);
		}

		[TestMethod]
		public void MustMapEachNativeAuthenticationSwitchIndependently()
		{
			sut.Map(Keys.Applications.AllowNativeAuthWindowsHello, true, settings);

			Assert.IsTrue(settings.Applications.NativeAuthentication.AllowWindowsHello);
			Assert.IsFalse(settings.Applications.NativeAuthentication.AllowWebAuthn);
			Assert.IsFalse(settings.Applications.NativeAuthentication.AllowCredentialUi);
			Assert.IsFalse(settings.Applications.NativeAuthentication.AllowWebAccountManager);
			Assert.IsFalse(settings.Applications.NativeAuthentication.AllowSecurityKeyUi);

			sut.Map(Keys.Applications.AllowNativeAuthWebAuthn, true, settings);
			sut.Map(Keys.Applications.AllowNativeAuthCredentialUi, true, settings);
			sut.Map(Keys.Applications.AllowNativeAuthWebAccountManager, true, settings);
			sut.Map(Keys.Applications.AllowNativeAuthSecurityKeyUi, true, settings);

			Assert.IsTrue(settings.Applications.NativeAuthentication.AllowWebAuthn);
			Assert.IsTrue(settings.Applications.NativeAuthentication.AllowCredentialUi);
			Assert.IsTrue(settings.Applications.NativeAuthentication.AllowWebAccountManager);
			Assert.IsTrue(settings.Applications.NativeAuthentication.AllowSecurityKeyUi);
		}

		[TestMethod]
		public void MustMapRestoreFocus()
		{
			sut.Map(Keys.Applications.NativeAuthRestoreFocus, false, settings);

			Assert.IsFalse(settings.Applications.NativeAuthentication.RestoreFocus);

			sut.Map(Keys.Applications.NativeAuthRestoreFocus, true, settings);

			Assert.IsTrue(settings.Applications.NativeAuthentication.RestoreFocus);
		}

		[TestMethod]
		public void MustIgnoreValuesOfWrongType()
		{
			sut.Map(Keys.Applications.AllowNativeAuthWindowsHello, "true", settings);
			sut.Map(Keys.Applications.AllowNativeAuthWebAuthn, 1, settings);
			sut.Map(Keys.Applications.AllowNativeAuthCredentialUi, null, settings);
			sut.Map(Keys.Applications.AllowNativeAuthWebAccountManager, new object(), settings);
			sut.Map(Keys.Applications.AllowNativeAuthSecurityKeyUi, 1.0, settings);

			Assert.IsFalse(settings.Applications.NativeAuthentication.IsAnyAllowed);
		}

		[TestMethod]
		public void MustNotAffectNativeAuthenticationWhenMappingOtherKeys()
		{
			sut.Map("unrelatedKey", true, settings);
			sut.Map(Keys.Applications.Whitelist, new System.Collections.Generic.List<object>(), settings);

			Assert.IsFalse(settings.Applications.NativeAuthentication.IsAnyAllowed);
		}

		[TestMethod]
		public void KeysMustBeDistinctAndNotCollideWithExistingOnes()
		{
			var keys = new[]
			{
				Keys.Applications.AllowNativeAuthCredentialUi,
				Keys.Applications.AllowNativeAuthSecurityKeyUi,
				Keys.Applications.AllowNativeAuthWebAccountManager,
				Keys.Applications.AllowNativeAuthWebAuthn,
				Keys.Applications.AllowNativeAuthWindowsHello,
				Keys.Applications.NativeAuthRestoreFocus,
				Keys.Applications.Active,
				Keys.Applications.Blacklist,
				Keys.Applications.Whitelist
			};

			CollectionAssert.AllItemsAreUnique(keys);
		}
	}
}
