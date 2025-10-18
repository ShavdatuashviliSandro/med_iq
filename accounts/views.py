from django.contrib.auth import authenticate
from django.conf import settings
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework_simplejwt.tokens import AccessToken
from datetime import datetime, timezone

from .serializers import LoginSerializer

DEFAULT_SCOPE = 'user'

class LoginAPIView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data['email']
        password = serializer.validated_data['password']

        user = authenticate(request, username=email, password=password)
        if not user:
            return Response({'detail': 'Invalid credentials'}, status=status.HTTP_401_UNAUTHORIZED)

        token = AccessToken.for_user(user)
        # add custom claims
        token['uid'] = user.id
        token['scope'] = DEFAULT_SCOPE

        # cookie settings
        token_str = str(token)
        response = Response({
            'token': token_str,
            'user_id': user.id,
            'ttl_seconds': int(token.lifetime.total_seconds()),
            'scope': DEFAULT_SCOPE,
            'exp': int(token['exp']),
        }, status=status.HTTP_200_OK)

        max_age = int(token.lifetime.total_seconds())
        expires = datetime.fromtimestamp(int(token['exp']), tz=timezone.utc)
        response.set_cookie(
            key=settings.AUTH_COOKIE_NAME,
            value=token_str,
            httponly=True,
            secure=settings.AUTH_COOKIE_SECURE,
            samesite=settings.AUTH_COOKIE_SAMESITE,
            max_age=max_age,
            expires=expires,
            path='/',
        )
        return response

class LogoutAPIView(APIView):
    def post(self, request):
        response = Response({'detail': 'Logged out'}, status=status.HTTP_200_OK)
        response.delete_cookie(settings.AUTH_COOKIE_NAME, path='/')
        return response
