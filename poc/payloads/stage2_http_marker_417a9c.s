.syntax unified
.thumb
.section .text.stage2_http_marker_417a9c,"ax",%progbits
.global stage2_http_marker_417a9c
.type stage2_http_marker_417a9c,%function
.thumb_func
stage2_http_marker_417a9c:
    @ We are running inside taos_httpServer_tcpClientSocketCb while the
    @ /locale connection is live.  Its global 0x2001a93c holds the expected
    @ encoded-connection family (observed by LED read as 0x400).
    @ Try the small socket identifiers through the real HTTP send wrapper at
    @ 0x417a9c.  The response is deliberately tiny so the wrapper's 0x578-byte
    @ in-flight limit is not exhausted by earlier candidates.
    push  {r3, r4, r5, r6, r7, lr}
    ldr   r4, =0x2001a93c
    ldr   r4, [r4]                 @ expected high byte mask, live value
    adr   r5, marker               @ complete minimal HTTP response
    ldr   r6, =marker_end-marker
    ldr   r10, =0x00417a9d         @ taos_http_sendData (Thumb entry)
    movs  r7, #0                   @ candidate low byte
try_socket:
    mov   r0, r7
    orrs  r0, r4
    mov   r1, r5
    mov   r2, r6
    movs  r3, #0
    sub   sp, #8                    @ fifth argument goes at call-entry [sp]
    movs  r12, #1                   @ final chunk
    str   r12, [sp]
    blx   r10
    add   sp, #8
    adds  r7, #1
    cmp   r7, #16
    bne   try_socket
halt:
    b     halt

    .align 2
marker:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nDASH_HTTP_OK_417A9C\n"
marker_end:
    .align 2
.ltorg
.size stage2_http_marker_417a9c, .-stage2_http_marker_417a9c
