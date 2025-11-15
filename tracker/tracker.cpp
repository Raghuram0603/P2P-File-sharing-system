#include <iostream>
#include <sstream>
#include <vector>
#include <string>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <pthread.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <map>
#include <set>
#include <algorithm>
#include <cstdlib>
#include <cerrno>

using namespace std;

#define BUFFER_SIZE 524288
#define CHUNK_SIZE 524288

struct UsersInfo {
    string username;
    string password;
    string ip;
    int port;
};

struct ChunkInfo {
    int index;
    string hash;
    set<string> holders;
};

struct Finfo {
    string fname;
    string fpath;
    string owner;
    long long filesize;
    string hash;
    vector<ChunkInfo> chunks;
};

struct GrpInfo {
    string name;
    string owner;
    set<string> members;
    set<string> joinRequests;
    map<string, Finfo> files;
};

map<string, UsersInfo> users;
pthread_mutex_t usersMutex = PTHREAD_MUTEX_INITIALIZER;
map<string, GrpInfo> grps;
pthread_mutex_t grpsMutex = PTHREAD_MUTEX_INITIALIZER;

bool sendRes(int clSock, const string& res) {
    ssize_t total_sent = 0;
    ssize_t len = res.length();
    while (total_sent < len) {
        ssize_t sent = send(clSock, res.c_str() + total_sent, len - total_sent, 0);
        if (sent == -1) {
            if (errno == EINTR) continue; 
            cerr << "Error while sending response: " << strerror(errno) << endl;
            return false;
        }
        total_sent += sent;
    }
    return true;
}

void* manageClient(void* sock) {
    int clSock = *(int*)sock;
    delete (int*)sock; 

    char buffer[BUFFER_SIZE] = {0};
    ssize_t readSize;
    string currUser;

    while ((readSize = recv(clSock, buffer, BUFFER_SIZE - 1, 0)) > 0) {
        buffer[readSize] = '\0';
        string command(buffer);
        string res;
        istringstream iss(command);
        string cmd;
        iss >> cmd;

        cout << "Received command: " << cmd << endl;

        if (cmd == "create_user") {
            string uname, pswd, ip;
            int port;
            iss >> uname >> pswd >> ip >> port;
            pthread_mutex_lock(&usersMutex);
            if (users.find(uname) == users.end()) {
                users[uname] = {uname, pswd, ip, port};
                res = "User created successfully.";
                cout << "User " << uname << " created with IP:port " << ip << ":" << port << endl;
            } else {
                res = "User already exists.";
            }
            pthread_mutex_unlock(&usersMutex);
        } else if (cmd == "login") {
            string uname, pswd, ip;
            int port;
            iss >> uname >> pswd >> ip >> port;
            pthread_mutex_lock(&usersMutex);
            if (users.find(uname) != users.end() && users[uname].password == pswd) {
                users[uname].ip = ip;
                users[uname].port = port;
                currUser = uname;
                res = "Login successful.";
                cout << "User " << uname << " logged in from " << ip << ":" << port << endl;
            } else {
                res = "Login failed.";
            }
            pthread_mutex_unlock(&usersMutex);
        } else if (cmd == "create_group") {
            if (currUser.empty()) {
                res = "Please login first.";
            } else {
                string grpName;
                iss >> grpName;
                pthread_mutex_lock(&grpsMutex);
                if (grps.find(grpName) == grps.end()) {
                    grps[grpName] = {grpName, currUser, {currUser}, {}, {}};
                    res = "Group created successfully.";
                } else {
                    res = "Group already exists.";
                }
                pthread_mutex_unlock(&grpsMutex);
            }
        }
        else if(cmd == "stop_share"){

            string groupId, file;
            iss>>groupId>>file;

            string user=currUser;

            if(grps.find(groupId)==grps.end()){
                res="Not member of this group";
                continue;
            }
            else{

                auto& gIt=grps[groupId];
                for(auto& finfo: gIt.files){
                    auto& x=finfo.second;
                    if(x.fname==file){
                        for(auto& c: x.chunks){
                            c.holders.erase(user);
                        }
                    }
                }
                res="File sharing stopped";
            }

        }
         else if (cmd == "join_group") {
            if (currUser.empty()) {
                res = "Please login first.";
            } else {
                string grpName;
                iss >> grpName;
                pthread_mutex_lock(&grpsMutex);
                if (grps.find(grpName) != grps.end()) {
                    if (grps[grpName].members.find(currUser) == grps[grpName].members.end()) {
                        grps[grpName].joinRequests.insert(currUser);
                        res = "Join request sent.";
                    } else {
                        res = "You are already a member of this group.";
                    }
                } else {
                    res = "Group does not exist.";
                }
                pthread_mutex_unlock(&grpsMutex);
            }
        } else if (cmd == "leave_group") {
            if (currUser.empty()) {
                res = "Please login first.";
            } else {
                string grpName;
                iss >> grpName;
                pthread_mutex_lock(&grpsMutex);
                if (grps.find(grpName) != grps.end()) {
                    if (grps[grpName].members.find(currUser) != grps[grpName].members.end()) {
                        grps[grpName].members.erase(currUser);
                        if (grps[grpName].owner == currUser && !grps[grpName].members.empty()) {
                            grps[grpName].owner = *grps[grpName].members.begin();
                        }
                        res = "Left group successfully.";
                    } else {
                        res = "You are not a member of this group.";
                    }
                } else {
                    res = "Group does not exist.";
                }
                pthread_mutex_unlock(&grpsMutex);
            }
        } else if (cmd == "list_requests") {
            if (currUser.empty()) {
                res = "Please login first.";
            } else {
                string grpName;
                iss >> grpName;
                pthread_mutex_lock(&grpsMutex);
                if (grps.find(grpName) != grps.end()) {
                    if (grps[grpName].owner == currUser) {
                        if (grps[grpName].joinRequests.empty()) {
                            res = "No pending join requests for group " + grpName + ".";
                        } else {
                            res = "Pending join requests for group " + grpName + ":\n";
                            for (const auto& user : grps[grpName].joinRequests) {
                                res += user + "\n";
                            }
                        }
                    } else {
                        res = "You are not the owner of this group.";
                    }
                } else {
                    res = "Group does not exist.";
                }
                pthread_mutex_unlock(&grpsMutex);
            }
        } else if (cmd == "accept_request") {
            if (currUser.empty()) {
                res = "Please login first.";
            } else {
                string grpName, uname;
                iss >> grpName >> uname;
                pthread_mutex_lock(&grpsMutex);
                if (grps.find(grpName) != grps.end()) {
                    if (grps[grpName].owner == currUser) {
                        if (grps[grpName].joinRequests.find(uname) != grps[grpName].joinRequests.end()) {
                            grps[grpName].members.insert(uname);
                            grps[grpName].joinRequests.erase(uname);
                            res = "User " + uname + " added to the group.";
                        } else {
                            res = "No join request from this user.";
                        }
                    } else {
                        res = "You are not the owner of this group.";
                    }
                } else {
                    res = "Group does not exist.";
                }
                pthread_mutex_unlock(&grpsMutex);
            }
        } else if (cmd == "list_groups") {
            pthread_mutex_lock(&grpsMutex);
            if (grps.empty()) {
                res = "No groups available.";
            } else {
                res = "Available groups:\n";
                for (const auto& group : grps) {
                    res += group.first + "\n";
                }
            }
            pthread_mutex_unlock(&grpsMutex);
        } else if (cmd == "list_files") {
            if (currUser.empty()) {
                res = "Please login first.";
            } else {
                string grpId;
                iss >> grpId;
                pthread_mutex_lock(&grpsMutex);
                if (grps.find(grpId) != grps.end()) {
                    if (grps[grpId].members.find(currUser) != grps[grpId].members.end()) {
                        if (grps[grpId].files.empty()) {
                            res = "No files in this group.";
                        } else {
                            res = "Files in group " + grpId + ":\n";
                            for (const auto& file : grps[grpId].files) {
                                res += file.second.fname + " (Uploaded by: " + file.second.owner + 
                                       ", Size: " + to_string(file.second.filesize) + " bytes)\n";
                            }
                        }
                    } else {
                        res = "You are not a member of this group.";
                    }
                } else {
                    res = "Group does not exist.";
                }
                pthread_mutex_unlock(&grpsMutex);
            }
        } else if (cmd == "upload_file") {
            if (currUser.empty()) {
                res = "Please login first.";
            } else {
                string fpath, grpId;
                long long filesize;
                string file_hash;
                iss >> fpath >> grpId >> filesize >> file_hash;
                
                pthread_mutex_lock(&grpsMutex);
                if (grps.find(grpId) != grps.end()) {
                    if (grps[grpId].members.find(currUser) != grps[grpId].members.end()) {
                        size_t found = fpath.find_last_of("/\\");
                        string fname = (found != string::npos) ? fpath.substr(found + 1) : fpath;
                        
                        Finfo newFile;
                        newFile.fname = fname;
                        newFile.fpath = fpath;
                        newFile.owner = currUser;
                        newFile.filesize = filesize;
                        newFile.hash = file_hash;
                        
                        string chunk_hash;
                        int chunkInd = 0;
                        while (iss >> chunk_hash) {
                            newFile.chunks.push_back({chunkInd, chunk_hash, {currUser}});
                            chunkInd++;
                        }
                        
                        grps[grpId].files[fname] = newFile;
                        res = "File uploaded successfully.";
                    } else {
                        res = "You are not a member of this group.";
                    }
                } else {
                    res = "Group does not exist.";
                }
                pthread_mutex_unlock(&grpsMutex);
            }
        } else if (cmd == "download_file") {
            if (currUser.empty()) {
                res = "Please login first.";
            } else {
                string grpId, fname;
                iss >> grpId >> fname;
                pthread_mutex_lock(&grpsMutex);
                if (grps.find(grpId) != grps.end()) {
                    if (grps[grpId].members.find(currUser) != grps[grpId].members.end()) {
                        if (grps[grpId].files.find(fname) != grps[grpId].files.end()) {
                            const Finfo& file = grps[grpId].files[fname];
                            res = "FILE_INFO " + file.fpath + " " + to_string(file.filesize) + " " + file.hash;
                            for (const auto& chunk : file.chunks) {
                                res += " " + to_string(chunk.index) + " " + chunk.hash;
                                for (const auto& holder : chunk.holders) {
                                    res += " " + holder + " " + users[holder].ip + " " + to_string(users[holder].port);
                                }
                                res += ";";
                            }

                        } else {
                            res = "File not found in the group.";
                        }
                    } else {
                        res = "You are not a member of this group.";
                    }
                } else {
                    res = "Group does not exist.";
                }
                pthread_mutex_unlock(&grpsMutex);
            }
        } 
        else if (cmd == "update_chunks") {
            if (currUser.empty()) {
                res = "Please login first.";
            } else {
                string grpId, fname;
                iss >> grpId >> fname;
                vector<int> newChunks;
                int chunkInd;
                while (iss >> chunkInd) {
                    newChunks.push_back(chunkInd);
                }
                pthread_mutex_lock(&grpsMutex);
                if (grps.find(grpId) != grps.end()) {
                    if (grps[grpId].files.find(fname) != grps[grpId].files.end()) {
                        Finfo& file = grps[grpId].files[fname];
                        for (int index : newChunks) {
                            if (index < file.chunks.size()) {
                                file.chunks[index].holders.insert(currUser);
                            }
                        }
                        res = "Chunks updated successfully.";
                    } else {
                        res = "File not found in the group.";
                    }
                } else {
                    res = "Group does not exist.";
                }
                pthread_mutex_unlock(&grpsMutex);
            }
        } 
        else {
            res = "Invalid command.";
        }
        if (!sendRes(clSock, res)) {
            break;
        }
        memset(buffer, 0, BUFFER_SIZE);
    }
    if (readSize == 0) {
        cout << "Client disconnected.\n";
    } else if (readSize == -1) {
        cerr << "recv failed: " << strerror(errno) << endl;
        }
    close(clSock);
    return NULL;
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        cerr << "Usage: " << argv[0] << " <tracker_info_file> <tracker_number>\n";
        return 1;
    }
    string trackerFile = argv[1];
    int trackerNum = stoi(argv[2]);
    
    int fd = open(trackerFile.c_str(), O_RDONLY);
    if (fd == -1) {
        cerr << "Unable to open tracker info file: " << strerror(errno) << endl;
        return 1;
    }

    char buffer[BUFFER_SIZE];
    string trackerInfo;
    ssize_t bytesRead;
    while ((bytesRead = read(fd, buffer, BUFFER_SIZE)) > 0) {
        trackerInfo.append(buffer, bytesRead);
    }
    close(fd);

    istringstream iss(trackerInfo);
    string trackerIP;
    int trackerPort;
    for (int i = 1; i <= trackerNum; ++i) {
        if (!(iss >> trackerIP >> trackerPort)) {
            cerr << "Invalid tracker info file or tracker number.\n";
            return 1;
        }
    }

    int serverFd;
    struct sockaddr_in addr;
    int opt = 1;
    
    if ((serverFd = socket(AF_INET, SOCK_STREAM, 0)) == 0) {
        cerr << "Socket creation failed: " << strerror(errno) << endl;
        exit(EXIT_FAILURE);
    }
    
    if (setsockopt(serverFd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt))) {
        cerr << "setsockopt failed: " << strerror(errno) << endl;
        exit(EXIT_FAILURE);
    }
    
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(trackerIP.c_str());
    addr.sin_port = htons(trackerPort);
    
    if (bind(serverFd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        cerr << "Bind failed: " << strerror(errno) << endl;
        exit(EXIT_FAILURE);
    }
    
    if (listen(serverFd, SOMAXCONN) < 0) {
        cerr << "Listen failed: " << strerror(errno) << endl;
        exit(EXIT_FAILURE);
    }
    
    cout << "Tracker is listening on " << trackerIP << ":" << trackerPort << endl;
    
    while(true) {
        int *new_sock = new int;
        struct sockaddr_in client_addr;
        socklen_t addrlen = sizeof(client_addr);
        if ((*new_sock = accept(serverFd, (struct sockaddr *)&client_addr, &addrlen)) < 0) {
            cerr << "Accept failed: " << strerror(errno) << endl;
            delete new_sock;
            continue;
        }
        
        pthread_t thread_id;
        if (pthread_create(&thread_id, NULL, manageClient, (void*)new_sock) < 0) {
            cerr << "Could not create thread: " << strerror(errno) << endl;
            delete new_sock;
            continue;
        }
        pthread_detach(thread_id);
    }
    
    close(serverFd);
    return 0;
}