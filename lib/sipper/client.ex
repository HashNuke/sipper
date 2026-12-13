defmodule Sipper.Client do
  @moduledoc """
  UDP SIP user agent client.

  Starts an endpoint on an ephemeral loopback port, builds requests with a
  unique branch, tracks client transactions, and delivers responses to the
  caller as `{ref, event}` messages. `await/2` is a convenience for tests and
  scripts. Applications supply and receive bodies unchanged.
  """

  alias Sipper.{Endpoint, Message}

  @type t :: pid()

  defdelegate start_link(opts \\ []), to: Endpoint
  defdelegate child_spec(opts), to: Endpoint

  @doc "Returns the bound local UDP port."
  def local_port(client), do: Endpoint.local_port(client)

  @doc "Returns the local IP tuple."
  def local_ip(client), do: Endpoint.local_ip(client)

  @doc "Sends an OPTIONS request and returns a transaction reference."
  def options(client, target, opts \\ []) do
    request(client, "OPTIONS", target, opts)
  end

  @doc "Sends a request built from a method and target URI."
  def request(client, method, target, opts \\ []) do
    Endpoint.request(client, method, target, opts)
  end

  @doc "Sends an INVITE request and returns a transaction reference."
  def invite(client, target, opts \\ []) do
    request(client, "INVITE", target, opts)
  end

  @doc "Sends an already-built request message."
  def request_message(client, %Message{} = message, opts \\ []) do
    Endpoint.request_message(client, message, opts)
  end

  @doc """
  Waits for the next event of a transaction.

  Returns `{:ok, response}` for a SIP response and `{:ok, {:timeout, reason}}`
  when the client transaction expired locally.
  """
  def await(ref, timeout \\ 5_000) do
    receive do
      {:sipper, ^ref, {:response, response}} -> {:ok, response}
      {:sipper, ^ref, {:timeout, reason}} -> {:ok, {:timeout, reason}}
      {:sipper, ^ref, {:transport_error, reason}} -> {:error, {:transport_error, reason}}
    after
      timeout -> {:error, :timeout}
    end
  end

  @doc "Waits for any event of a transaction, including provisional responses."
  def await_event(ref, timeout \\ 5_000) do
    receive do
      {:sipper, ^ref, event} -> {:ok, event}
    after
      timeout -> {:error, :timeout}
    end
  end

  @doc """
  Sends a CANCEL for a pending INVITE transaction.

  Refuses to cancel after a final response, where the caller must use ACK and
  BYE instead.
  """
  def cancel(client, invite_ref) do
    Endpoint.cancel(client, invite_ref)
  end

  @doc "Builds and sends the ACK for a dialog-establishing 2xx response."
  def ack(client, invite_ref, response, opts \\ []) do
    Endpoint.ack(client, invite_ref, response, opts)
  end

  @doc "Sends a BYE within a confirmed dialog."
  def bye(client, dialog, opts \\ []) do
    Endpoint.bye(client, dialog, opts)
  end

  @doc "Returns the confirmed dialog for an INVITE transaction and 2xx response."
  def dialog(client, invite_ref, response) do
    Endpoint.dialog(client, invite_ref, response)
  end

  @doc "Sends a response for a received server transaction."
  def respond(client, server_key, response) do
    Endpoint.respond(client, server_key, response)
  end
end
