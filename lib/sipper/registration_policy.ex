defmodule Sipper.RegistrationPolicy do
  @moduledoc """
  Pure registration retry and expiry decisions from RFC 3261 section 10.
  """

  # RFC 3261 §10.2.4. The margin is measured from the actual expiry,
  # so a shorter grant also gets refreshed before its own deadline.
  @doc false
  @spec refresh_margin_ms(pos_integer(), 1..99) :: pos_integer()
  def refresh_margin_ms(grant, percent), do: grant * ((100 - percent) * 10)

  @doc false
  @spec crlf_allowed?(boolean(), boolean(), term()) :: boolean()
  def crlf_allowed?(true, true, seconds), do: valid_expiry?(seconds)
  def crlf_allowed?(_, _, _), do: false

  @doc false
  # RFC 5630 §5.1.1.1. The binding identity follows the registrar,
  # independently of TLS used only on the hop to an outbound proxy.
  @spec profile(boolean(), boolean(), boolean()) ::
          :secure_route_required | :invalid_option | :sip | :sips
  def profile(true, false, _), do: :secure_route_required
  def profile(_, _, false), do: :invalid_option
  def profile(_, true, true), do: :sips
  def profile(_, false, true), do: :sip

  @doc false
  @spec conflict?(non_neg_integer(), boolean(), non_neg_integer() | :invalid_expiry) :: boolean()
  def conflict?(0, true, 0), do: false
  def conflict?(0, true, _), do: true
  def conflict?(_, _, _), do: false

  @doc false
  @spec resume?(boolean(), boolean(), boolean()) :: boolean()
  def resume?(true, true, true), do: true
  def resume?(_, _, _), do: false

  @doc false
  @spec sign?(boolean(), boolean(), boolean()) :: boolean()
  def sign?(true, false, _), do: false
  def sign?(_, _, live), do: live

  @doc false
  @spec cleanup?(boolean(), boolean()) :: boolean()
  def cleanup?(_, true), do: true
  def cleanup?(pending, false), do: pending

  @doc false
  @spec uncertain(boolean()) :: :cleanup | :reject
  def uncertain(true), do: :cleanup
  def uncertain(false), do: :reject

  @doc false
  @spec activation(:initial | :live | :expired, boolean()) ::
          :activate | :reject | :lose | :cleanup
  def activation(:expired, _), do: :cleanup
  def activation(:live, false), do: :lose
  def activation(:initial, false), do: :reject
  def activation(_, true), do: :activate

  @doc false
  # RFC 3261 §17.1.2.2. Timer E repeats the existing transaction.
  @spec transmit?(boolean(), :retransmit | :positive | :remove, boolean()) :: boolean()
  def transmit?(_, :retransmit, live), do: live
  def transmit?(stopped, action, live), do: write?(stopped, action == :remove, live)

  @doc false
  @spec write?(boolean(), boolean(), boolean(), boolean()) :: boolean()
  def write?(stopped, removal, live, stream_lost),
    do: write?(stopped or stream_lost, removal, live)

  @doc false
  @spec write?(boolean(), boolean(), boolean()) :: boolean()
  def write?(_, _, false), do: false
  def write?(true, false, _), do: false
  def write?(_, _, true), do: true

  @doc false
  @spec live?(integer(), integer()) :: boolean()
  def live?(now, deadline), do: now < deadline

  @doc false
  @spec renew?(boolean(), boolean(), boolean()) :: boolean()
  def renew?(true, true, false), do: true
  def renew?(_, _, _), do: false

  @doc false
  @spec backoff(pos_integer()) :: 1 | 2 | 4 | 8 | 16
  def backoff(1), do: 1
  def backoff(2), do: 2
  def backoff(3), do: 4
  def backoff(4), do: 8
  def backoff(_), do: 16

  @doc false
  @spec retirement(boolean(), boolean()) :: :wait | :remove | :cancel
  def retirement(true, _), do: :wait
  def retirement(false, true), do: :remove
  def retirement(false, false), do: :cancel

  @doc false
  @spec failure(boolean(), boolean()) :: :end | :wait | :refresh_failed
  def failure(true, _), do: :refresh_failed
  def failure(false, true), do: :wait
  def failure(false, false), do: :end

  @doc false
  @spec provisional?(100..699) :: boolean()
  def provisional?(status), do: status < 200

  @doc false
  @spec valid_expiry?(term()) :: boolean()
  def valid_expiry?(seconds), do: is_integer(seconds) and seconds > 0 and seconds <= 4_294_967_295

  @doc """
  Decides whether a 423 Min-Expires response permits a retry.

  A removal (requested expiry 0) is never converted into a positive
  registration. A retry only happens when the server's minimum is larger than
  the requested interval.
  """
  @spec next_expiry(integer(), integer() | nil, integer()) :: {:retry, integer()} | :error
  def next_expiry(_current, _min_expires, 0), do: :error

  def next_expiry(current, min_expires, _requested)
      when is_integer(min_expires) and min_expires > current,
      do: {:retry, min_expires}

  def next_expiry(_current, _min_expires, _requested), do: :error

  @doc """
  Chooses the binding expiry for the Contact that matches our registration.

  The Contact expires parameter is authoritative for that binding; otherwise
  the response Expires value applies.
  """
  @spec binding_expiry(integer(), integer() | nil) :: integer()
  def binding_expiry(global_expires, nil), do: global_expires
  def binding_expiry(_global_expires, contact_expires), do: contact_expires

  @doc false
  @spec retry(non_neg_integer(), integer() | nil | :invalid_expiry, 0..2) ::
          {:retry, pos_integer()} | :error
  def retry(_, _, 2), do: :error

  def retry(current, minimum, _) when is_integer(minimum) and minimum <= 4_294_967_295,
    do: next_expiry(current, minimum, current)

  def retry(_, _, _), do: :error

  @doc "Registration lifecycle state after a final 200."
  @spec state(integer()) :: :active | :inactive
  def state(0), do: :inactive
  def state(_expires), do: :active
end
