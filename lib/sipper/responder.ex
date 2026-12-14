defmodule Sipper.Responder do
  @moduledoc """
  Response policy for server transactions.

  RFC 4320 section 4 and RFC 3261 section 8.2.6.2 constrain delayed non-INVITE
  responses and the 100 Trying timing:

    * no provisional response other than 100 is ever sent;
    * on UDP, 100 may not be sent before Timer E has been reset to T2;
    * a 100 is required if nothing else has been sent by that boundary;
    * 408 is never sent on the wire; local timeout stays local.
  """

  alias Sipper.Message

  @type dialog_id :: {binary(), binary(), binary()}
  @type receipt :: {dialog_id(), {pos_integer(), non_neg_integer(), binary()}}

  # RFC 3262 §§3 and 7.2. Method and tags are case-sensitive.
  @doc false
  @spec prack_status(receipt() | nil, receipt() | nil) :: 200 | 481
  def prack_status(nil, _), do: 481
  def prack_status(expected, received), do: if(expected === received, do: 200, else: 481)

  # RFC 3262 §10 and RFC 3261 §25.1. Bound significant digits before conversion.
  @rack ~r/\A0*([0-9]{1,10})[ \t]+0*([0-9]{1,10})[ \t]+([a-zA-Z0-9.!%*_+`'~-]+)\z/
  @doc false
  @spec receipt(Sipper.Message.t()) :: receipt() | nil
  def receipt(request) do
    with [value] <- Message.get_all(request, "RAck"),
         [r, c, method] <- Regex.run(@rack, value, capture: :all_but_first),
         {rseq, ""} when rseq in 1..4_294_967_295 <- Integer.parse(r),
         {seq, ""} when seq in 0..2_147_483_647 <- Integer.parse(c),
         id when is_binary(id) <- Message.call_id(request),
         local when is_binary(local) <- Message.to_tag(request),
         remote when is_binary(remote) <- Message.from_tag(request) do
      {{id, local, remote}, {rseq, seq, method}}
    else
      _ -> nil
    end
  end

  @doc "Only 100 Trying is a legal provisional response to a non-INVITE."
  @spec provisional_allowed?(integer()) :: boolean()
  def provisional_allowed?(status), do: status == 100

  @doc """
  Elapsed milliseconds until a non-INVITE client's Timer E is reset to T2.

  The deadline follows the capped doubling sequence from T1. It is not simply
  T2 - T1 when the ratio is not a power of two: T1=300, T2=4000 reaches T2 at
  4500ms after fires at 300, 900, 2100 and 4500ms.
  """
  @spec trying_deadline(pos_integer(), pos_integer()) :: non_neg_integer()
  def trying_deadline(t1, t2) when t1 > 0 and t2 > 0 do
    deadline(0, t1, t2)
  end

  @spec deadline(non_neg_integer(), pos_integer(), pos_integer()) :: non_neg_integer()
  defp deadline(elapsed, interval, t2) when interval >= t2, do: elapsed

  defp deadline(elapsed, interval, t2) do
    deadline(elapsed + interval, min(2 * interval, t2), t2)
  end

  @doc "True when a 100 Trying may be sent at `elapsed` milliseconds."
  @spec trying_allowed?(non_neg_integer(), boolean(), pos_integer(), pos_integer()) :: boolean()
  def trying_allowed?(elapsed, reliable, t1, t2) do
    reliable or elapsed >= trying_deadline(t1, t2)
  end

  @doc "True when a 100 Trying is still required at `elapsed` milliseconds."
  @spec must_send_trying?(non_neg_integer(), boolean(), boolean(), pos_integer(), pos_integer()) ::
          boolean()
  def must_send_trying?(elapsed, responded?, _reliable, t1, t2) do
    not responded? and elapsed >= trying_deadline(t1, t2)
  end

  @doc "408 is a local timeout report, never a response for a non-INVITE."
  @spec final_status_allowed?(integer()) :: boolean()
  def final_status_allowed?(status), do: status != 408 and status >= 200 and status <= 699
end
