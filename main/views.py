from django.http import HttpResponse


def index(request):
    return HttpResponse(f'<h1>Med AI</h1>">')