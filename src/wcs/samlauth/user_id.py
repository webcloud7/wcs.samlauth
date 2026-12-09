from wcs.samlauth.interfaces import ISAMLUserIdGetter
from wcs.samlauth.plugin import ISamlAuthPlugin
from zope.component import adapter
from zope.interface import implementer
from zope.interface import Interface


@implementer(ISAMLUserIdGetter)
@adapter(ISamlAuthPlugin, Interface)
class DefaultUserIdGetter:
    """
    Default implementation of user id getter.
    """

    def __init__(self, plugin, request):
        self.plugin = plugin
        self.request = request

    def get_user_id(self, auth):
        """
        Compute the user id based on the provided authentication information. Default is
        to retrieve the id passed by the IDP.

        :param auth: OneLogin SAML2 auth response
        """
        return auth.get_nameid()
