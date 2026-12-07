[1mdiff --git a/docker-compose.yml b/docker-compose.yml[m
[1mindex 0b6e390..855a18c 100644[m
[1m--- a/docker-compose.yml[m
[1m+++ b/docker-compose.yml[m
[36m@@ -4,7 +4,7 @@[m [mservices:[m
       context: ./client[m
     restart: unless-stopped[m
     ports:[m
[31m-      - "127.0.0.1:8080:80"[m
[32m+[m[32m      - "80:80"[m
     depends_on:[m
       backend:[m
         condition: service_healthy[m
[36m@@ -51,4 +51,4 @@[m [mservices:[m
         condition: service_healthy[m
 [m
 volumes:[m
[31m-  intellisecops-data:[m
[32m+[m[32m  intellisecops-data:[m
\ No newline at end of file[m
