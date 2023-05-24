/*
This is intentionally vulnerable in a trivial to exploit way so don't ever
run this outside of testing exploitation!!!!
*/

#include <stdio.h>
#include <string.h>

#include <stdlib.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#define PORT 31337u
#define BUFFSIZE 512

void copybuf(char *buffer) {
    char vulnbuffer[256];
    strcpy(vulnbuffer, buffer);
}

void main() {
    char buffer[BUFFSIZE];
    char protoname[] = "tcp";
    int server_sockfd, client_sockfd;
    socklen_t client_len;
    struct protoent *proto;
    struct sockaddr_in client_address, server_address;

    proto = getprotobyname(protoname);
    server_sockfd = socket(AF_INET, SOCK_STREAM, proto->p_proto);

    server_address.sin_family = AF_INET;
    server_address.sin_addr.s_addr = htonl(INADDR_ANY);
    server_address.sin_port = htons(PORT);

    if (bind(server_sockfd, (struct sockaddr*)&server_address,
            sizeof(server_address)) == -1) {
        perror("Error binding");
        exit(EXIT_FAILURE);
    }
    if (listen(server_sockfd, 5) == -1) {
        perror("Error listening");
        exit(EXIT_FAILURE);
    }
    fprintf(stderr, "Listening on port %d\n", PORT);


    client_len = sizeof(client_address);
    client_sockfd = accept(server_sockfd, (struct sockaddr*)&client_address,
        &client_len);
    read(client_sockfd, buffer, BUFFSIZE);
    printf("Received:\n");
    printf("%s\n", buffer);
    close(client_sockfd);

    copybuf(buffer);

    printf("Graceful exit! No crashes here!");
}
