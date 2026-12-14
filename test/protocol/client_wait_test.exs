defmodule Sipper.Protocol.ClientWaitTest do
  use ExUnit.Case, async: true
  alias Sipper.{Client, Message}

  @ip {127, 0, 0, 1}

  test "both waits see provisional and non-2xx responses after a local timeout" do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(socket)
    {:ok, client} = Client.start_link(ip: @ip)

    for wait <- [&Client.await/2, &Client.await_response/2] do
      {:ok, ref} = Client.invite(client, "sip:600@127.0.0.1:#{port}")
      assert {:ok, {@ip, src, raw}} = :gen_udp.recv(socket, 0, 500)
      request = Message.parse!(raw)
      assert request.method == "INVITE"
      assert {:error, :timeout} = wait.(ref, 0)

      for status <- [180, 486] do
        response =
          request
          |> Message.response(status, Message.reason_phrase(status))
          |> Message.put_first("To", Message.get(request, "To") <> ";tag=peer")

        :ok = :gen_udp.send(socket, @ip, src, Message.encode(response))
        assert {:ok, %Message{status: ^status}} = wait.(ref, 500)
      end

      assert {:ok, {@ip, ^src, "ACK " <> _}} = :gen_udp.recv(socket, 0, 500)
    end
  end

  test "actual Timer F expiry keeps its identity on both paths" do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(socket)
    {:ok, client} = Client.start_link(ip: @ip, t1: 10)
    target = "sip:600@127.0.0.1:#{port}"
    {:ok, original} = Client.options(client, target)
    {:ok, adapted} = Client.options(client, target)
    assert {:ok, {:timeout, :timer_f}} = Client.await(original, 2000)
    assert {:error, {:transaction_timeout, :timer_f}} = Client.await_response(adapted, 2000)
  end

  test "legacy waits keep transaction expiry distinct from a mailbox deadline" do
    ref = make_ref()
    send(self(), {:sipper, ref, {:timeout, :timer_f}})
    assert {:ok, {:timeout, :timer_f}} = Client.await(ref, 0)
    assert {:error, :timeout} = Client.await(ref, 0)
    send(self(), {:sipper, ref, {:timeout, :timer_b}})
    assert {:ok, {:timeout, :timer_b}} = Client.await_event(ref, 0)
  end

  test "a local timeout leaves late responses and unrelated events available" do
    ref = make_ref()
    other = make_ref()
    send(self(), {:sipper, other, {:timeout, :timer_b}})
    send(self(), {:sipper, ref, :unrelated})
    assert {:error, :timeout} = Client.await_response(ref, 0)

    for status <- [100, 183, 486, 200] do
      message = %Message{status: status}
      send(self(), {:sipper, ref, {:response, message}})
      assert {:ok, ^message} = Client.await_response(ref)
    end

    assert {:ok, :unrelated} = Client.await_event(ref, 0)
    assert {:ok, {:timeout, :timer_b}} = Client.await(other, 0)
  end

  test "only the response adapter changes transaction timeout" do
    ref = make_ref()
    send(self(), {:sipper, ref, {:timeout, :timer_f}})
    assert {:error, {:transaction_timeout, :timer_f}} = Client.await_response(ref, 0)

    for wait <- [&Client.await/2, &Client.await_response/2] do
      failure = {:transport_error, {:socket, :closed}}
      send(self(), {:sipper, ref, failure})
      assert {:error, ^failure} = wait.(ref, 0)
    end
  end

  test "dial discovery and silent registrar expiry keep their original failure shapes" do
    {:ok, client} =
      Client.start_link(ip: @ip, dialog_resolver: fn _, _ -> {:error, :nxdomain} end)

    assert {:error, {:discover, %Sipper.URI{}, nil}} =
             Client.dial(client, "sip:600@lab.invalid", body: "abc")

    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(socket)
    {:ok, registrar} = Client.start_link(ip: @ip, t1: 10)

    assert {:error, {:response, {:timeout, :timer_f}}} =
             Client.register(registrar, registrar: "sip:127.0.0.1:#{port}", timeout: 2000)
  end

  test "the raw client publishes named result types for callers" do
    {:ok, types} = Code.Typespec.fetch_types(Client)

    for name <- [
          :await_result,
          :response_result,
          :dial_result,
          :dial_success,
          :pending_answer,
          :dial_failure,
          :ack_failure,
          :answer_success
        ] do
      assert Enum.any?(types, &match?({:type, {^name, _, []}}, &1)), "missing #{name}()"
    end
  end
end
