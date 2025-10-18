from rest_framework_simplejwt.authentication import JWTAuthentication
from django.conf import settings

class CookieJWTAuthentication(JWTAuthentication):
    def authenticate(self, request):
        header = self.get_header(request)
        raw_token = None

        if header is None:
            # Try cookie
            cookie_name = getattr(settings, 'AUTH_COOKIE_NAME', 'jwt')
            token = request.COOKIES.get(cookie_name)
            if token:
                raw_token = token.encode('utf-8')
        else:
            raw_token = self.get_raw_token(header)

        if raw_token is None:
            return None

        validated_token = self.get_validated_token(raw_token)
        return self.get_user(validated_token), validated_token
