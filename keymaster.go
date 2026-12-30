package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	pb "graveflower/proto"

	"google.golang.org/protobuf/proto"
)

// request/response messages: quasar.keymaster_proxy_client.proto
// (yandex_io/libs/keymaster_proxy_client)
//
// [magic 0x42FA851F big endian u32][payload len big endian u32][protobuf Request]

const kmMagic = 0x42FA851F

type KeyMaster struct {
	SocketPath string
}

func (km *KeyMaster) call(request *pb.Request) (*pb.Response, error) {
	payload, err := proto.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	conn, err := net.DialTimeout("unix", km.SocketPath, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", km.SocketPath, err)
	}
	defer conn.Close()

	frame := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], kmMagic)
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	frame = append(frame, payload...)

	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(frame); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}

	head := make([]byte, 8)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}
	if binary.BigEndian.Uint32(head[0:4]) != kmMagic {
		return nil, fmt.Errorf("bad response magic: %08x", binary.BigEndian.Uint32(head[0:4]))
	}
	body := make([]byte, binary.BigEndian.Uint32(head[4:8]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}

	resp := &pb.Response{}
	if err := proto.Unmarshal(body, resp); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	if er := resp.GetErrorResponse(); er != nil {
		return nil, fmt.Errorf("keymaster error: %s", er.GetText())
	}
	return resp, nil
}

// Sign returns the raw rsa-sha256 signature of payload
func (km *KeyMaster) Sign(payload []byte) ([]byte, error) {
	resp, err := km.call(&pb.Request{
		Request: &pb.Request_SignRequest{
			SignRequest: &pb.SignRequest{Payload: payload},
		},
	})
	if err != nil {
		return nil, err
	}
	return resp.GetSignResponse().GetPayload(), nil
}

// ExportPublicKey returns the der SubjectPublicKeyInfo of the device key
func (km *KeyMaster) ExportPublicKey() ([]byte, error) {
	resp, err := km.call(&pb.Request{
		Request: &pb.Request_ExportKeyRequest{
			ExportKeyRequest: &pb.ExportKeyRequest{},
		},
	})
	if err != nil {
		return nil, err
	}
	return resp.GetExportKeyResponse().GetPayload(), nil
}
