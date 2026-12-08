from plone import api
from plone.app.testing import TEST_USER_ID
from wcs.samlauth.tests import FunctionalTesting
from wcs.samlauth.tests.user_id_adapters import EmailUserIdGetter
from wcs.samlauth.tests.user_id_adapters import EmptyUserIdGetter
from zope.component import getGlobalSiteManager
import requests
import transaction


# Keycloak answers with a persistent NameID, since the SP takes over the
# first NameIDFormat of the IdP metadata. The value is part of the test realm.
SAML_NAMEID = 'G-0eea865f-877e-49bc-841a-28e37fb1ab95'
SAML_EMAIL = 'testuser@webcloud7.ch'


class UserIdGetterTestMixin:
    user_id_getter = None

    def setUp(self):
        super().setUp()
        self.grant('Manager')
        self.fetch_metadata_from_idp()
        if self.user_id_getter:
            getGlobalSiteManager().registerAdapter(self.user_id_getter)

    def tearDown(self):
        if self.user_id_getter:
            getGlobalSiteManager().unregisterAdapter(self.user_id_getter)
        super().tearDown()

    def saml_user_ids(self):
        transaction.begin()
        return [user.getId() for user in api.user.get_users() if user.getId() != TEST_USER_ID]


class TestDefaultUserId(UserIdGetterTestMixin, FunctionalTesting):

    def test_user_id_defaults_to_saml_nameid(self):
        self._login_keycloak_test_user()
        self.assertEqual(
            [SAML_NAMEID], self.saml_user_ids(),
            'Expect the SAML NameID to be used as user id')


class TestCustomUserId(UserIdGetterTestMixin, FunctionalTesting):
    user_id_getter = EmailUserIdGetter

    def test_user_is_created_with_custom_user_id(self):
        self._login_keycloak_test_user()
        self.assertEqual(
            [SAML_EMAIL], self.saml_user_ids(),
            'Expect the user id from the custom getter, not the NameID')

    def test_plone_session_is_created_for_custom_user_id(self):
        session, url = self._login_keycloak_test_user()
        self.assertTrue(session.get('__ac'), 'Expect a plone session')

        response = requests.get(url, cookies=session)
        self.assertTrue(
            self._find_content(response.content, '.userrole-authenticated'),
            'Expect a body class userrole-authenticated')

    def test_existing_user_is_matched_by_custom_user_id(self):
        api.user.create(
            username=SAML_EMAIL, email=SAML_EMAIL, properties={'fullname': 'Old Name'})
        transaction.commit()

        self._login_keycloak_test_user()

        self.assertEqual(
            [SAML_EMAIL], self.saml_user_ids(),
            'Expect the existing user to be reused, not a new one created')
        self.assertEqual(
            'Test User', api.user.get(userid=SAML_EMAIL).getProperty('fullname'),
            'Expect the properties of the existing user to be updated')


class TestEmptyUserId(UserIdGetterTestMixin, FunctionalTesting):
    user_id_getter = EmptyUserIdGetter

    def test_no_user_and_no_session_without_user_id(self):
        session, url = self._login_keycloak_test_user()
        self.assertFalse(session.get('__ac'), 'Expect no plone session')
        self.assertEqual([], self.saml_user_ids(), 'Expect no user to be created')
