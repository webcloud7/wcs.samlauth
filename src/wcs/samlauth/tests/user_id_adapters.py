from wcs.samlauth.interfaces import ISAMLUserIdGetter
from wcs.samlauth.plugin import ISamlAuthPlugin
from wcs.samlauth.utils import make_string
from zope.component import adapter
from zope.interface import implementer
from zope.publisher.interfaces.browser import IDefaultBrowserLayer


# Registered for IDefaultBrowserLayer, which is more specific than the
# default adapter's Interface. Unregistering them restores the default.
@implementer(ISAMLUserIdGetter)
@adapter(ISamlAuthPlugin, IDefaultBrowserLayer)
class EmailUserIdGetter:

    def __init__(self, plugin, request):
        self.plugin = plugin
        self.request = request

    def get_user_id(self, auth):
        return make_string(auth.get_friendlyname_attributes().get('email'))


@implementer(ISAMLUserIdGetter)
@adapter(ISamlAuthPlugin, IDefaultBrowserLayer)
class EmptyUserIdGetter:

    def __init__(self, plugin, request):
        self.plugin = plugin
        self.request = request

    def get_user_id(self, auth):
        return None
