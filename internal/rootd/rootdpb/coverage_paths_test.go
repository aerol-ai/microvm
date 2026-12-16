package rootdpb

import (
	"context"
	"net"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// The generated unary client returns the response only when Invoke
// succeeds. The round-trip test forces Unimplemented on every call but
// Version, so those success returns stay dark. An interceptor that
// answers each request with an empty response of the matching type
// walks them without a stub per call.
func TestUnaryClientSuccessReturns(t *testing.T) {
	lis := bufconn.Listen(1 << 16)
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		m, ok := req.(proto.Message)
		if !ok {
			return h(ctx, req)
		}
		respName := protoreflect.FullName(strings.TrimSuffix(string(m.ProtoReflect().Descriptor().FullName()), "Request") + "Response")
		mt, err := protoregistry.GlobalTypes.FindMessageByName(respName)
		if err != nil {
			t.Errorf("no response type %s: %v", respName, err)
			return h(ctx, req)
		}
		return mt.New().Interface(), nil
	}))
	RegisterRootHelperServer(srv, fakeHelper{})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///x", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	c := NewRootHelperClient(conn)
	for _, md := range RootHelper_ServiceDesc.Methods {
		m := reflect.ValueOf(c).MethodByName(md.MethodName)
		req := reflect.New(m.Type().In(1).Elem())
		out := m.Call([]reflect.Value{reflect.ValueOf(context.Background()), req})
		if err, _ := out[1].Interface().(error); err != nil || out[0].IsNil() {
			t.Fatalf("%s = %v, %v", md.MethodName, out[0], err)
		}
	}
}

// A nil message's ProtoReflect takes the generated MessageOf path, and
// each enum's methods are the ones a decoder uses on an unknown value.
func TestNilProtoReflectAndEnums(t *testing.T) {
	var walk func(msgs protoreflect.MessageDescriptors)
	walk = func(msgs protoreflect.MessageDescriptors) {
		for i := range msgs.Len() {
			d := msgs.Get(i)
			mt, err := protoregistry.GlobalTypes.FindMessageByName(d.FullName())
			if err != nil {
				// Map-entry messages have no Go type of their own.
				walk(d.Messages())
				continue
			}
			nilMsg := reflect.Zero(reflect.TypeOf(mt.New().Interface()))
			got := nilMsg.MethodByName("ProtoReflect").Call(nil)
			if len(got) != 1 || got[0].IsNil() {
				t.Fatalf("nil %s ProtoReflect = %v", d.FullName(), got)
			}
			walk(d.Messages())
		}
	}
	walk(File_rootd_proto.Messages())

	protoregistry.GlobalTypes.RangeEnums(func(et protoreflect.EnumType) bool {
		if !strings.HasPrefix(string(et.Descriptor().FullName()), "aerolvm.rootd.v1.") {
			return true
		}
		for i := range et.Descriptor().Values().Len() {
			v := et.New(et.Descriptor().Values().Get(i).Number())
			rv := reflect.ValueOf(v)
			for _, name := range []string{"Enum", "String", "Descriptor", "Type", "Number", "EnumDescriptor"} {
				m := rv.MethodByName(name)
				if !m.IsValid() {
					t.Fatalf("%v missing %s", et.Descriptor().FullName(), name)
				}
				if out := m.Call(nil); name == "Enum" && (len(out) != 1 || out[0].IsNil()) {
					t.Fatalf("%v.Enum() = %v", v, out)
				}
			}
		}
		return true
	})
}

func TestPartsAndHostKinds(t *testing.T) {
	if got, want := Parts(), []string{PartNetns, PartFirewall, PartCgroup, PartFiles, PartImageUser, PartDiskQuota}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Parts = %v", got)
	}
	if got := HostKinds(); len(got) != 4 {
		t.Fatalf("HostKinds = %v", got)
	}
	for _, k := range append(HostKinds(), HostKind_HOST_KIND_UNSPECIFIED, HostKind(99)) {
		name := HostKindName(k)
		switch k {
		case HostKind_HOST_KIND_WORKERD:
			if name != "workerd" {
				t.Fatalf("HostKindName(%v) = %q", k, name)
			}
		case HostKind_HOST_KIND_WASM_WORKER:
			if name != "wasm_worker" {
				t.Fatalf("HostKindName(%v) = %q", k, name)
			}
		case HostKind_HOST_KIND_WASM_RESIDENT:
			if name != "wasm_resident" {
				t.Fatalf("HostKindName(%v) = %q", k, name)
			}
		case HostKind_HOST_KIND_FIRECRACKER:
			if name != "firecracker" {
				t.Fatalf("HostKindName(%v) = %q", k, name)
			}
		default:
			if name != "" {
				t.Fatalf("HostKindName(%v) = %q, want empty", k, name)
			}
		}
	}
}
