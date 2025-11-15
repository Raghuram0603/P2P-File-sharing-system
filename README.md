# AOS Assignment 3

## Tracker :
>To compile  : `g++ -o tracker tracker.cpp -lpthread`

>To run : `./tracker tracker_info.txt tracker_no`

## Client :
>To compile  : `g++ -o client client.cpp -lpthread -lssl -lcrypto`

>To run : `./client <IP>:<PORT> tracker_info.txt`

## Functionalities :
1. Create user : registers a user in the network
2. Login 
3. Create group : The user can create a group
4. Join group : the user can join the group 
5. Leave group : the user can leave a group 
6. List pending requests : the group owner can check the requests to join this group 
7. Accept requests : the group owner can add users to the group
8. List groups : displays all the groups avaliable in the network
9. List files : displays all the files that are shared in the group
10. upload file : a user can upload a file 
11. download file : a user can download a file from the group 
12. show downloads : a user can view his downloads 
13. stop sharing : a user can stop sharing a file 
14. logout