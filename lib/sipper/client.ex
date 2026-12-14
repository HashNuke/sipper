defmodule Sipper.Client do
  @moduledoc """
  UDP SIP user agent client.

  Starts an endpoint on an ephemeral loopback port, builds requests with a
  unique branch, tracks client transactions, and delivers responses to the
  caller as `{:sipper, ref, event}` messages. `await/2` is a convenience for tests and
  scripts. Applications supply and receive bodies unchanged.
  """

  alias Sipper.{Endpoint, Message}

  @type t :: pid()
  @type branch :: binary()
  @type ref :: reference()
  @type wait_error :: :timeout | {:transport_error, term()}
  @type await_result :: {:ok, Message.t() | {:timeout, atom()}} | {:error, wait_error()}
  @type response_result ::
          {:ok, Message.t()} | {:error, wait_error() | {:transaction_timeout, atom()}}

  @typedoc "A peer offer in a successful INVITE response. Supply an answer in ACK with `answer/5`."
  @type pending_answer :: %{ref: ref(), response: Message.t(), offer: binary()}

  @typedoc """
  A completed dial. `:answer` contains the peer's SDP bytes. In delayed
  mode those bytes are its offer and the local answer is in `:ack`.
  """
  @type dial_success :: %{
          dialog: Sipper.Dialog.t(),
          response: Message.t(),
          ack: Message.t(),
          answer: binary(),
          offer_answer: Sipper.OfferAnswer.t(),
          invite_ref: ref()
        }

  @typedoc "A completed delayed answer. Here `:answer` contains the application's local bytes."
  @type answer_success :: %{
          dialog: Sipper.Dialog.t(),
          response: Message.t(),
          ack: Message.t(),
          answer: binary(),
          invite_ref: ref()
        }

  @type dial_timeout :: %{
          reason: atom(),
          ref: ref(),
          cancel: {:ok, ref()} | {:error, atom()}
        }
  @type negotiation_failure :: %{
          ref: ref(),
          response: Message.t(),
          offer_answer: Sipper.OfferAnswer.t()
        }
  @type ack_failure ::
          atom()
          | {:transport_error | :tls_handshake | :tls_identity | :learned_transport, term()}
  @type dial_failure ::
          ack_failure()
          | {:discover, Sipper.URI.t(), nil}
          | {:response, Message.t()}
          | {:unexpected, term()}
          | {:timeout, dial_timeout()}
          | {:missing_answer | :missing_offer | :invalid_offer | :no_pending_offer,
             negotiation_failure()}
  @type dial_result ::
          {:ok, dial_success()} | {:needs_answer, pending_answer()} | {:error, dial_failure()}
  @type error ::
          dial_failure()
          | {:response, {:timeout, atom()}}
          | {:contact_not_registered, Message.t()}
          | {:authentication_challenge, Message.t()}
          | {:timeout, atom()}
          | {:answer_required, map()}

  @doc "Starts a linked UDP endpoint for low-level transactions."
  @spec start_link(keyword()) :: GenServer.on_start()
  defdelegate start_link(opts \\ []), to: Endpoint

  @doc "Returns a supervisor child specification for the UDP endpoint."
  @spec child_spec(keyword()) :: Supervisor.child_spec()
  defdelegate child_spec(opts), to: Endpoint

  @doc "Returns the bound local UDP port."
  @spec local_port(t()) :: integer()
  def local_port(client), do: Endpoint.local_port(client)

  @doc "Returns the local IP tuple."
  @spec local_ip(t()) :: :inet.ip_address()
  def local_ip(client), do: Endpoint.local_ip(client)

  @doc "Sends an OPTIONS request and returns a transaction reference."
  @spec options(t(), binary(), keyword()) :: {:ok, reference()} | {:error, term()}
  def options(client, target, opts \\ []) do
    request(client, "OPTIONS", target, opts)
  end

  @doc "Sends a request built from a method and target URI."
  @spec request(t(), binary(), binary(), keyword()) :: {:ok, reference()} | {:error, term()}
  def request(client, method, target, opts \\ []) do
    Endpoint.request(client, method, target, opts)
  end

  @doc "Sends an INVITE request and returns a transaction reference."
  @spec invite(t(), binary(), keyword()) :: {:ok, reference()} | {:error, term()}
  def invite(client, target, opts \\ []) do
    request(client, "INVITE", target, opts)
  end

  @doc "Sends an already-built request message."
  @spec request_message(t(), Sipper.Message.t(), keyword()) ::
          {:ok, reference()} | {:error, term()}
  def request_message(client, %Message{} = message, opts \\ []) do
    Endpoint.request_message(client, message, opts)
  end

  @doc """
  Waits for the next event of a transaction.

  Returns `{:ok, response}` for a SIP response and `{:ok, {:timeout, reason}}`
  when the client transaction expired locally.
  """
  @spec await(reference(), timeout()) :: await_result()
  def await(ref, timeout \\ 5_000) do
    receive do
      {:sipper, ^ref, {:response, response}} -> {:ok, response}
      {:sipper, ^ref, {:timeout, reason}} -> {:ok, {:timeout, reason}}
      {:sipper, ^ref, {:transport_error, reason}} -> {:error, {:transport_error, reason}}
    after
      timeout -> {:error, :timeout}
    end
  end

  @doc """
  Waits up to five seconds by default for the next SIP response.

  Provisional and non-2xx messages are both `{:ok, response}`. A mailbox
  deadline returns `{:error, :timeout}` and leaves the transaction running.
  Transaction expiry returns `{:error, {:transaction_timeout, timer}}`.
  Transport errors retain their reason. See `t:response_result/0`.
  """
  @spec await_response(ref(), timeout()) :: response_result()
  def await_response(ref, timeout \\ 5_000), do: ref |> await(timeout) |> normalize_response()

  @doc false
  @spec normalize_response(await_result()) :: response_result()
  def normalize_response({:ok, {:timeout, timer}}), do: {:error, {:transaction_timeout, timer}}
  def normalize_response(result), do: result

  @doc "Waits for any event of a transaction, including provisional responses."
  @spec await_event(reference(), timeout()) :: {:ok, term()} | {:error, term()}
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
  @spec cancel(t(), reference()) :: {:ok, reference()} | {:error, atom()}
  def cancel(client, invite_ref) do
    Endpoint.cancel(client, invite_ref)
  end

  @doc "Builds and sends the ACK for a dialog-establishing 2xx response."
  @spec ack(t(), reference(), Sipper.Message.t(), keyword()) ::
          {:ok, map()} | {:error, ack_failure()}
  def ack(client, invite_ref, response, opts \\ []) do
    Endpoint.ack(client, invite_ref, response, opts)
  end

  @doc "Sends a BYE within a confirmed dialog."
  @spec bye(t(), Sipper.Dialog.t(), keyword()) :: {:ok, reference()} | {:error, term()}
  def bye(client, dialog, opts \\ []) do
    Endpoint.bye(client, dialog, opts)
  end

  @doc """
  Registers the configured contact with a registrar.

  Handles a Digest challenge through the endpoint retry chain and one 423
  (Interval Too Brief) retry using the server's Min-Expires value.
  """
  @spec register(t(), keyword()) :: {:ok, Sipper.Registration.t()} | {:error, term()}
  def register(client, opts \\ []) do
    do_register(client, opts, 0, 0)
  end

  @doc "Refreshes an existing registration with a new CSeq."
  @spec refresh(t(), Sipper.Registration.t(), keyword()) ::
          {:ok, Sipper.Registration.t()} | {:error, term()}
  def refresh(client, %Sipper.Registration{} = registration, opts \\ []) do
    do_register(
      client,
      Keyword.merge(
        [
          aor: registration.aor,
          registrar: registration.registrar,
          contact: registration.contact,
          call_id: registration.call_id,
          cseq: registration.cseq + 1,
          expires: opts[:expires] || registration.expires
        ],
        opts
      ),
      registration.cseq,
      0
    )
  end

  @doc "Removes the registered contact with Expires: 0."
  @spec unregister(t(), Sipper.Registration.t(), keyword()) ::
          {:ok, Sipper.Registration.t()} | {:error, term()}
  def unregister(client, %Sipper.Registration{} = registration, opts \\ []) do
    do_register(
      client,
      Keyword.merge(
        [
          aor: registration.aor,
          registrar: registration.registrar,
          contact: registration.contact,
          call_id: registration.call_id,
          cseq: registration.cseq + 1,
          expires: 0
        ],
        opts
      ),
      registration.cseq,
      0
    )
  end

  @spec do_register(t(), keyword(), integer(), non_neg_integer()) ::
          {:ok, Sipper.Registration.t()} | {:error, error()}
  defp do_register(client, opts, retry_cseq, attempt) do
    aor = opts[:aor] || default_aor(client, opts)
    registrar = opts[:registrar] || aor
    contact = opts[:contact] || default_contact(client, opts)
    expires = Keyword.get(opts, :expires, 60)
    call_id = opts[:call_id] || "#{unique_id()}@#{format_ip(local_ip(client))}"
    cseq = opts[:cseq] || retry_cseq + 1

    headers = [
      {"Expires", Integer.to_string(expires)},
      {"Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER"}
    ]

    case request(client, "REGISTER", registrar,
           from_uri: aor,
           to_uri: aor,
           contact: contact,
           call_id: call_id,
           cseq: cseq,
           user: opts[:user],
           headers: headers,
           credentials: opts[:credentials]
         ) do
      {:ok, ref} ->
        registration_after_send(
          client,
          ref,
          opts,
          %{aor: aor, registrar: registrar, contact: contact, call_id: call_id, expires: expires},
          cseq,
          attempt
        )

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec registration_after_send(t(), ref(), keyword(), map(), integer(), non_neg_integer()) ::
          {:ok, Sipper.Registration.t()} | {:error, error()}
  defp registration_after_send(client, ref, opts, context, cseq, attempt) do
    registration_result(client, ref, opts, context, cseq, attempt)
  end

  @spec registration_result(t(), ref(), keyword(), map(), integer(), non_neg_integer()) ::
          {:ok, Sipper.Registration.t()} | {:error, error()}
  defp registration_result(client, ref, opts, context, cseq, attempt) do
    case await_final(ref, opts[:timeout] || 5_000) do
      {:ok, %{status: 200} = response} ->
        registration_success(client, ref, response, context, cseq)

      {:ok, %{status: 423} = response} ->
        registration_interval(client, ref, response, opts, context, cseq, attempt)

      {:ok, %{status: status} = response} when status in [401, 407] ->
        {:error, {:authentication_challenge, response}}

      {:ok, response} ->
        {:error, {:response, response}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec registration_success(t(), ref(), Sipper.Message.t(), map(), integer()) ::
          {:ok, Sipper.Registration.t()} | {:error, error()}
  defp registration_success(client, ref, response, context, cseq) do
    cseq = final_cseq(client, ref, cseq)

    case contact_expiry(response, context.contact, context.expires) do
      {:ok, binding_expiry} ->
        {:ok,
         %Sipper.Registration{
           client: client,
           aor: context.aor,
           registrar: context.registrar,
           contact: context.contact,
           call_id: context.call_id,
           cseq: cseq,
           expires: binding_expiry,
           state: Sipper.RegistrationPolicy.state(binding_expiry),
           response: response
         }}

      :error ->
        {:error, {:contact_not_registered, response}}
    end
  end

  @spec registration_interval(
          t(),
          ref(),
          Sipper.Message.t(),
          keyword(),
          map(),
          integer(),
          non_neg_integer()
        ) :: {:ok, Sipper.Registration.t()} | {:error, error()}
  defp registration_interval(client, ref, response, opts, context, cseq, attempt) do
    cseq = final_cseq(client, ref, cseq)
    min_expires = min_expires(response)

    case Sipper.RegistrationPolicy.next_expiry(context.expires, min_expires, context.expires) do
      {:retry, next_expires} when attempt < 2 ->
        do_register(
          client,
          Keyword.merge(opts,
            aor: context.aor,
            registrar: context.registrar,
            contact: context.contact,
            call_id: context.call_id,
            cseq: cseq + 1,
            expires: next_expires
          ),
          cseq,
          attempt + 1
        )

      _ ->
        {:error, {:response, response}}
    end
  end

  @spec await_final(ref(), timeout()) ::
          {:ok, Sipper.Message.t() | {:timeout, atom()}} | {:error, error()}
  defp await_final(ref, timeout) do
    deadline = System.monotonic_time(:millisecond) + timeout
    do_await_final(ref, deadline)
  end

  @spec do_await_final(ref(), integer()) ::
          {:ok, Sipper.Message.t() | {:timeout, atom()}} | {:error, error()}
  defp do_await_final(ref, deadline) do
    remaining = max(deadline - System.monotonic_time(:millisecond), 0)

    case await_event(ref, remaining) do
      {:ok, {:response, %{status: status} = response}} when status >= 200 -> {:ok, response}
      {:ok, {:response, _provisional}} -> do_await_final(ref, deadline)
      {:ok, {:timeout, reason}} -> {:ok, {:timeout, reason}}
      {:ok, {:transport_error, reason}} -> {:error, {:transport_error, reason}}
      {:ok, event} -> {:ok, event}
      {:error, reason} -> {:error, reason}
    end
  end

  @spec final_cseq(t(), ref(), integer()) :: integer()
  defp final_cseq(client, ref, default) do
    case Endpoint.request_info(client, ref) do
      {:ok, %{request: request}} ->
        case Message.cseq(request) do
          {number, _method} -> number
          _ -> default
        end

      _ ->
        default
    end
  end

  @spec contact_expiry(Sipper.Message.t(), binary(), non_neg_integer()) ::
          {:ok, non_neg_integer()} | :error
  defp contact_expiry(response, our_contact, default) do
    global =
      case response |> Message.get("Expires") do
        nil -> default
        value -> parse_integer(value, default)
      end

    match =
      response
      |> Message.get_all("Contact")
      |> Enum.flat_map(&Message.split_unquoted(&1, ?,))
      |> Enum.find_value(&contact_binding(&1, our_contact, global))

    cond do
      match != nil -> {:ok, match}
      default == 0 -> {:ok, 0}
      true -> :error
    end
  end

  @spec contact_binding(binary(), binary(), non_neg_integer()) :: non_neg_integer() | nil
  defp contact_binding(value, our_contact, global) do
    address = Sipper.Address.parse(value)

    if address && Sipper.Address.uri_string(address) == our_contact do
      case Sipper.Address.param(address, "expires") do
        nil -> Sipper.RegistrationPolicy.binding_expiry(global, nil)
        text -> Sipper.RegistrationPolicy.binding_expiry(global, parse_integer(text, global))
      end
    end
  end

  @spec min_expires(Sipper.Message.t()) :: non_neg_integer() | nil
  defp min_expires(response) do
    case response |> Message.get("Min-Expires") do
      nil -> nil
      value -> parse_integer(value, nil)
    end
  end

  @spec parse_integer(binary(), integer() | nil) :: integer() | nil
  defp parse_integer(value, default) do
    case Integer.parse(String.trim(value)) do
      {number, ""} when number >= 0 -> number
      _ -> default
    end
  end

  @spec default_aor(t(), keyword()) :: binary()
  defp default_aor(client, opts) do
    user = opts[:user] || "sipper"
    host = opts[:domain] || format_ip(local_ip(client))
    "sip:#{user}@#{host}"
  end

  @spec default_contact(t(), keyword()) :: binary()
  defp default_contact(client, opts) do
    user = opts[:user] || "sipper"
    transport = if Endpoint.transport(client) == :tcp, do: ";transport=tcp", else: ""
    "sip:#{user}@#{format_ip(local_ip(client))}:#{local_port(client)}#{transport}"
  end

  @spec unique_id() :: binary()
  defp unique_id, do: :crypto.strong_rand_bytes(8) |> Base.encode16(case: :lower)

  @spec format_ip(:inet.ip_address() | binary()) :: binary()
  defp format_ip(ip) when is_tuple(ip), do: ip |> :inet.ntoa() |> to_string()
  defp format_ip(ip), do: ip

  @doc """
  Establishes an outgoing call. See `t:dial_result/0` for the three outcomes.

  The application supplies opaque SDP bytes. A local offer is answered by the
  2xx body. A delayed offer in the 2xx is answered with `opts[:answer]` in the
  ACK. Non-2xx finals roll the negotiation back to its prior agreed state.
  On timeout the error includes the invite ref and CANCEL result; the caller
  may still ACK a late 2xx or end the leg. A 2xx that cannot supply a usable
  session description is ACKed and terminated with BYE before an error is
  returned.
  """
  @spec dial(t(), binary(), keyword()) :: dial_result()
  def dial(client, target, opts \\ []) do
    invitation = Keyword.get(opts, :body)
    content_type = opts[:content_type] || "application/sdp"

    case invite(client, target,
           from_uri: opts[:from_uri],
           user: opts[:user],
           body: invitation,
           content_type: content_type,
           credentials: opts[:credentials],
           headers: opts[:headers]
         ) do
      {:ok, ref} -> start_dial(client, ref, invitation, content_type, opts)
      {:error, reason} -> {:error, reason}
    end
  end

  @spec start_dial(t(), ref(), binary() | nil, binary(), keyword()) ::
          dial_result()
  defp start_dial(client, ref, invitation, content_type, opts) do
    deadline = System.monotonic_time(:millisecond) + (opts[:timeout] || 5_000)
    opts = Keyword.put(opts, :deadline, deadline)
    state = Sipper.OfferAnswer.new(ref)

    state =
      case invitation do
        nil ->
          state

        body ->
          {:ok, state} = Sipper.OfferAnswer.offer(state, ref, body, content_type)
          state
      end

    wait_for_answer(client, ref, state, opts)
  end

  @spec wait_for_answer(t(), ref(), Sipper.OfferAnswer.t(), keyword()) ::
          dial_result()
  defp wait_for_answer(client, ref, state, opts) do
    deadline = opts[:deadline] || System.monotonic_time(:millisecond) + (opts[:timeout] || 5_000)
    timeout = max(deadline - System.monotonic_time(:millisecond), 0)

    case await_event(ref, timeout) do
      {:ok, {:response, %{status: status} = response}} ->
        response_event(client, ref, state, response, status, opts)

      {:ok, {:timeout, reason}} ->
        {:ok, _state} = Sipper.OfferAnswer.reject(state, ref)
        cancel = cancel(client, ref)
        {:error, {:timeout, %{reason: reason, ref: ref, cancel: cancel}}}

      {:ok, {:transport_error, reason}} ->
        rollback_error(state, ref, {:transport_error, reason})

      {:ok, event} ->
        {:error, {:unexpected, event}}

      {:error, :timeout} ->
        {:ok, _state} = Sipper.OfferAnswer.reject(state, ref)
        cancel = cancel(client, ref)
        {:error, {:timeout, %{reason: :local_deadline, ref: ref, cancel: cancel}}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec response_event(
          t(),
          ref(),
          Sipper.OfferAnswer.t(),
          Sipper.Message.t(),
          integer(),
          keyword()
        ) :: dial_result()
  defp response_event(client, ref, state, response, status, opts) when status < 200 do
    if status == 180 and opts[:on_provisional], do: opts[:on_provisional].(response, ref)
    body = Sipper.Message.body(response)

    state =
      if Sipper.OfferAnswer.pending?(state) and state.pending.direction == :local do
        Sipper.OfferAnswer.note_early(
          state,
          Sipper.Message.to_tag(response),
          body,
          Sipper.Message.get(response, "Content-Type")
        )
      else
        state
      end

    wait_for_answer(client, ref, state, opts)
  end

  defp response_event(client, ref, state, response, status, opts) when status < 300 do
    handle_success(client, ref, state, response, opts)
  end

  defp response_event(_client, ref, state, response, _status, _opts) do
    rollback_error(state, ref, {:response, response})
  end

  @spec rollback_error(Sipper.OfferAnswer.t(), ref(), error()) :: {:error, error()}
  defp rollback_error(state, ref, error) do
    {:ok, _state} = Sipper.OfferAnswer.reject(state, ref)
    {:error, error}
  end

  @spec handle_success(t(), ref(), Sipper.OfferAnswer.t(), Sipper.Message.t(), keyword()) ::
          dial_result()
  defp handle_success(client, ref, %{pending: nil} = state, response, opts) do
    body = Sipper.Message.body(response)
    content_type = Sipper.Message.get(response, "Content-Type")

    case {body, opts[:body]} do
      {"", nil} ->
        reject_success(client, ref, state, response, opts, :missing_offer)

      {nonempty, nil} ->
        pending_nil_body(client, ref, state, response, nonempty, content_type, opts)

      {_body, _invitation} ->
        if state.agreed do
          finish_call(client, ref, state, response, nil, state.agreed, opts)
        else
          reject_success(client, ref, state, response, opts, :no_pending_offer)
        end
    end
  end

  defp handle_success(client, ref, %{pending: %{direction: :local}} = state, response, opts) do
    body = Sipper.OfferAnswer.body(response)
    content_type = Sipper.Message.get(response, "Content-Type")

    {answer_body, answer_type} =
      case Sipper.OfferAnswer.early_answer(state, Sipper.Message.to_tag(response)) do
        {early_body, early_type} -> {early_body, early_type}
        nil -> {body, content_type}
      end

    if answer_body == "" or not Sipper.OfferAnswer.session_body?(answer_type) do
      reject_success(client, ref, state, response, opts, :missing_answer)
    else
      case Sipper.OfferAnswer.accept_answer(state, ref, answer_body, answer_type) do
        {:ok, state, answer, _status} ->
          finish_call(client, ref, state, response, nil, answer, opts)

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp handle_success(_client, _ref, _state, _response, _opts),
    do: {:error, :offer_already_pending}

  @spec reject_success(t(), ref(), Sipper.OfferAnswer.t(), Sipper.Message.t(), keyword(), atom()) ::
          {:error, {atom(), map()}} | {:error, error()}
  defp reject_success(client, ref, state, response, opts, reason) do
    {:ok, rolled_back} = Sipper.OfferAnswer.reject(state, ref)

    case ack(client, ref, response, body: opts[:answer] || "", content_type: "application/sdp") do
      {:ok, %{dialog: dialog}} ->
        _ = bye(client, dialog)
        {:error, {reason, %{ref: ref, response: response, offer_answer: rolled_back}}}

      {:error, error} ->
        {:error, error}
    end
  end

  @spec pending_nil_body(
          t(),
          ref(),
          Sipper.OfferAnswer.t(),
          Sipper.Message.t(),
          binary(),
          binary() | nil,
          keyword()
        ) ::
          dial_result()
  defp pending_nil_body(client, ref, state, response, body, content_type, opts) do
    if Sipper.OfferAnswer.session_body?(content_type) do
      delayed_answer(client, ref, state, response, body, content_type, opts)
    else
      reject_success(client, ref, state, response, opts, :invalid_offer)
    end
  end

  @spec delayed_answer(
          t(),
          ref(),
          Sipper.OfferAnswer.t(),
          Sipper.Message.t(),
          binary(),
          binary() | nil,
          keyword()
        ) :: dial_result()
  defp delayed_answer(client, ref, state, response, body, content_type, opts) do
    case Sipper.OfferAnswer.remote_offer(state, ref, body, content_type) do
      {:ok, state} ->
        answer = opts[:answer]

        if answer do
          {:ok, state, answer} =
            Sipper.OfferAnswer.answer(
              state,
              ref,
              answer,
              opts[:answer_content_type] || content_type
            )

          finish_call(client, ref, state, response, answer, body, opts)
        else
          {:needs_answer, %{ref: ref, response: response, offer: body}}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec finish_call(
          t(),
          ref(),
          Sipper.OfferAnswer.t(),
          Sipper.Message.t(),
          binary() | nil,
          binary() | nil,
          keyword()
        ) :: {:ok, dial_success()} | {:error, dial_failure()}
  defp finish_call(client, ref, state, response, ack_body, answer, opts) do
    case ack(client, ref, response,
           body: ack_body,
           content_type: opts[:answer_content_type] || "application/sdp"
         ) do
      {:ok, %{dialog: dialog, ack: ack}} ->
        {:ok,
         %{
           dialog: dialog,
           response: response,
           ack: ack,
           answer: answer,
           offer_answer: state,
           invite_ref: ref
         }}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc """
  Supplies the application's answer for a delayed offer and sends the ACK.

  The SDP bytes are placed in the ACK unchanged. See `t:answer_success/0`.
  """
  @spec answer(t(), reference(), Sipper.Message.t(), binary(), keyword()) ::
          {:ok, answer_success()} | {:error, ack_failure()}
  def answer(client, ref, response, sdp, opts \\ []) do
    with {:ok, dialog} <- dialog(client, ref, response),
         {:ok, %{ack: ack}} <-
           ack(client, ref, response,
             body: sdp,
             content_type: opts[:content_type] || "application/sdp"
           ) do
      {:ok, %{dialog: dialog, response: response, ack: ack, answer: sdp, invite_ref: ref}}
    end
  end

  @doc "Returns the confirmed dialog for an INVITE transaction and 2xx response."
  @spec dialog(t(), reference(), Sipper.Message.t()) ::
          {:ok, Sipper.Dialog.t()} | {:error, atom()}
  def dialog(client, invite_ref, response) do
    Endpoint.dialog(client, invite_ref, response)
  end

  @doc "Sends a response for a received server transaction."
  @spec respond(t(), term(), Sipper.Message.t()) :: {:ok, Sipper.Message.t()} | {:error, atom()}
  def respond(client, server_key, response) do
    Endpoint.respond(client, server_key, response)
  end
end
