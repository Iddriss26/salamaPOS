"""
URL configuration for config project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/5.2/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
from django.urls import path

from accounts.device_views import (
    approve_device_view,
    deactivate_device_view,
    pairing_code_view,
    reactivate_device_view,
    register_device_view,
    reject_device_view,
)

from accounts.device_views import (
    approve_device_view,
    deactivate_device_view,
    device_detail_view,
    device_list_view,
    pairing_code_view,
    reactivate_device_view,
    register_device_view,
    reject_device_view,
)
from accounts.views import login_view, logout_view
from core.views import ping

urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/ping/', ping),
    path('api/auth/login/', login_view),
    path('api/auth/logout/', logout_view),
    path('api/devices/', device_list_view),
    path('api/devices/register/', register_device_view),
    path('api/devices/<str:device_id>/pairing-code/', pairing_code_view),
    path('api/devices/<str:device_id>/approve/', approve_device_view),
    path('api/devices/<str:device_id>/reject/', reject_device_view),
    path('api/devices/<str:device_id>/deactivate/', deactivate_device_view),
    path('api/devices/<str:device_id>/reactivate/', reactivate_device_view),
    path('api/devices/<str:device_id>/', device_detail_view),
]