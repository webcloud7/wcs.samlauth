from zope.interface import Interface


class ISAMLUserPropertiesMutator(Interface):
    """
    Interface for user properties in SAML authentication.
    """

    def mutate(user, userinfo, properties):
        """
        Mutate the user properties based on the provided userinfo.

        :param user: Plone user object.
        :param userinfo: Dictionary containing user information.
        :param properties: Dictionary containing current user properties
        :return: None. Updates properties by reference
        """


class ISAMLUserIdGetter(Interface):
    """
    Interface for user id in SAML authentication.
    """

    def get_user_id(auth):
        """
        Compute the user id based on the provided authentication information.

        :param auth: OneLogin SAML2 auth response
        :return: User id (str) used to look up or create the Plone user.
            An empty value aborts the login.
        """
